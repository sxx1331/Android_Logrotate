#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <pthread.h>
#include <zstd.h> // 必须引入 zstd
#include "ini.h" // 引入 inih 的头文件

#include <logger.h>
#include <logprint.h>

#define MAX_DEVICES 2
#define SOCKET_PATH "/tmp/my_logger_cmd.sock"

#define DEBUG_STEP(fmt, ...) do { \
    printf("[DEBUG-STEP][%s:%d]: " fmt "\n", __FUNCTION__, __LINE__, ##__VA_ARGS__); \
    fflush(stdout); \
} while(0)

// ==========================================
// 移植部分：RingBuffer 核心参数与结构
// ==========================================
#define RING_BUF_SIZE (512 * 1024)       // 512KB 环形缓冲区
#define COMPRESS_THRESHOLD (64 * 1024)   // 64KB 触发压缩
#define WRITE_BLOCK_SIZE (4 * 1024)      // 4KB 对齐落盘
#define FLUSH_INTERVAL 60                // 60秒强制落盘
#define MAX_FILE_SIZE (2 * 1024 * 1024)  // 单个压缩文件 2MB 后轮转

typedef struct {
    char buffer[RING_BUF_SIZE+8192];
    size_t head;
    size_t tail;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
} LogRingBuffer;

LogRingBuffer g_rb = { 
    .head = 0, .tail = 0, 
    .mutex = PTHREAD_MUTEX_INITIALIZER, 
    .cond = PTHREAD_COND_INITIALIZER 
};

// 全局安全退出标志位 (整合了原版 stop_flag 和 g_running)
static volatile sig_atomic_t g_running = 1;


// ---------------------------------------------------------
// 1. 定义配置集装箱 (包含所有的 global 和 filters)
// ---------------------------------------------------------

// 链表节点：用于保存数量不定的过滤规则
typedef struct filter_rule {
    char channel[32];         // 目标通道，如 "radio"
    char tag[64];             // 模块名，如 "otad"
    char level[16];           // 等级，如 "E"
    struct filter_rule* next; // 下一个节点
} filter_rule_t;

typedef struct {
    // [global] 基础配置
    char nand_base_path[256];
    char index_file_path[256];
    int max_rotated_logs;
    off_t log_rotate_size_bytes;

    // [_filter] 动态过滤规则链表头
    filter_rule_t* filters; 
} app_config_t;




// ==========================================
// 全局配置与状态 (你的原版逻辑)
// ==========================================
typedef struct {
    const char* device_path;
    const char* label;
    int read_fd;
    int filter_level; 
    AndroidLogFormat* local_format; 
} log_input_t;

typedef struct {
    char nand_base_path[256];
    char index_file_path[256];
    int current_index;
    int max_rotated_logs;
    off_t log_rotate_size_bytes;
} log_output_t;

static log_input_t g_inputs[MAX_DEVICES];
static int g_dev_count = MAX_DEVICES;
static log_output_t g_out;
static int g_server_sock = -1;

// ==========================================
// Index 文件管理
// ==========================================
int read_current_index(const char* index_path) {
    FILE* f = fopen(index_path, "r");
    int index = 1;
    if (f) {
        if (fscanf(f, "%d", &index) != 1) index = 1;
        fclose(f);
    }
    return index;
}

void save_current_index(const char* index_path, int index) {
    FILE* f = fopen(index_path, "w");
    if (f) {
        fprintf(f, "%d\n", index);
        fsync(fileno(f)); 
        fclose(f);
    }
}

// ==========================================
// 移植部分：生产者 (写入环形缓冲区)
// ==========================================
void log_ring_buffer_write(const char* data, size_t len) {
    if (len <= 0) return;

    pthread_mutex_lock(&g_rb.mutex);
    
    // 如果满了就丢弃，保护内存
    if (g_rb.tail - g_rb.head + len >= RING_BUF_SIZE) {
        pthread_mutex_unlock(&g_rb.mutex);
        DEBUG_STEP("警告: 环形缓冲区已满，丢弃日志 (%zu 字节)", len);
        return; 
    }

    size_t offsetTail = g_rb.tail % RING_BUF_SIZE;
    char * pTail = g_rb.buffer + offsetTail;
    size_t first_part = RING_BUF_SIZE - offsetTail;
    
    if (first_part < len) {
        memcpy(pTail, data, first_part);
        memcpy(g_rb.buffer, data+first_part, len - first_part);
    } else {
         memcpy(pTail, data, len);
    }
    
    g_rb.tail += len;
    
    // 超过 64KB 水位线，唤醒后台线程
    if ((g_rb.tail - g_rb.head) >= COMPRESS_THRESHOLD) {
        pthread_cond_signal(&g_rb.cond);
    }
    pthread_mutex_unlock(&g_rb.mutex);
}

// 把 Android Log 对象格式化为字符串，并直接塞入 RingBuffer
void log_format_and_push(AndroidLogFormat* format, AndroidLogEntry* entry) {
    if (!entry || !format) return;
    char line_buffer[LOGGER_ENTRY_MAX_LEN];
    size_t out_len = 0; 
    char* formatted_line = android_log_formatLogLine(format, line_buffer, sizeof(line_buffer), entry, &out_len);

    if (formatted_line && out_len > 0) {
        log_ring_buffer_write(formatted_line, out_len);
    }
}

// ==========================================
// 轮转辅助函数 (结合你的 Index 逻辑)
// ==========================================
int rotate_and_open_new_file(int old_fd) {
    if (old_fd >= 0) {
        fsync(old_fd);
        close(old_fd);
    }

    g_out.current_index++;
    if (g_out.current_index > g_out.max_rotated_logs) {
        g_out.current_index = 1;
    }
    save_current_index(g_out.index_file_path, g_out.current_index);

    char nand_target[256];
    // 注意后缀变为 .zst (ZSTD 压缩包)
    snprintf(nand_target, sizeof(nand_target), "%s.%d.zst", g_out.nand_base_path, g_out.current_index);
    DEBUG_STEP("日志轮转，打开新文件: %s", nand_target);
    return open(nand_target, O_CREAT | O_WRONLY | O_TRUNC, 0664);
}

// ==========================================
// 移植部分：消费者 (压缩并 4K 对齐落盘)
// ==========================================
void* compression_thread(void* arg) {
    (void)arg;
    DEBUG_STEP("ZSTD 后台压缩线程已启动");
    
    // 打开第一个文件
    int fd = rotate_and_open_new_file(-1);
    int current_log_size = 0;

    ZSTD_CCtx* cctx = ZSTD_createCCtx();
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, 5);
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_windowLog, 18); 
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_contentSizeFlag, 0); 
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, 0);    
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_dictIDFlag, 0);      

    size_t out_buf_size = ZSTD_CStreamOutSize() + WRITE_BLOCK_SIZE;
    char* out_buf = malloc(out_buf_size);
    char* in_raw = malloc(COMPRESS_THRESHOLD+8192);
    size_t pending_io = 0;
    time_t last_flush = time(NULL);

    pthread_mutex_lock(&g_rb.mutex);

    // 映射 g_running (你的) 替代 stop_flag (原作者的)
    while (g_running == 1) {
        size_t current_len = g_rb.tail - g_rb.head;
        
        // 挂起等待唤醒
        if (current_len < COMPRESS_THRESHOLD && g_running == 1) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += (FLUSH_INTERVAL - (time(NULL) - last_flush));
            pthread_cond_timedwait(&g_rb.cond, &g_rb.mutex, &ts);
        }

        current_len = g_rb.tail - g_rb.head;
        time_t now = time(NULL);
        int is_time_up = (now - last_flush >= FLUSH_INTERVAL) || (g_running == 0);
        int need_end_file = (g_running == 0) || (current_log_size > g_out.log_rotate_size_bytes);

        if (current_len >= COMPRESS_THRESHOLD || (is_time_up && current_len > 0) || need_end_file) {
            ZSTD_EndDirective mode = (need_end_file || is_time_up) ? ZSTD_e_end : (pending_io > 4000 ? ZSTD_e_flush : ZSTD_e_continue);
            
            size_t to_read = (current_len >= COMPRESS_THRESHOLD+8192) ? COMPRESS_THRESHOLD : current_len;
            
            if (to_read > 0) {
                size_t offsetHead = g_rb.head % RING_BUF_SIZE;
                if (offsetHead + to_read > RING_BUF_SIZE) {
                    size_t first_part = RING_BUF_SIZE - offsetHead;
                    memcpy(in_raw, g_rb.buffer + offsetHead, first_part);
                    memcpy(in_raw + first_part, g_rb.buffer, to_read - first_part);
                } else {
                    memcpy(in_raw, g_rb.buffer + offsetHead, to_read);
                }
                g_rb.head += to_read;
            }
            
            pthread_mutex_unlock(&g_rb.mutex); // 解锁执行耗时计算

            ZSTD_inBuffer input = { in_raw, to_read, 0 };
            int finished = 0;
            while (!finished) {
                ZSTD_outBuffer output = { out_buf + pending_io, out_buf_size - pending_io, 0 };
                size_t remaining = ZSTD_compressStream2(cctx, &output, &input, mode);
                pending_io += output.pos;

                // 4K 对齐落盘
                int write_pos = 0;
                while (pending_io >= WRITE_BLOCK_SIZE) {
                    ssize_t written = write(fd, out_buf + write_pos, WRITE_BLOCK_SIZE);
                    if (written > 0) {
                        write_pos += written;
                        current_log_size += written;
                        pending_io -= written;
                    }
                }
                
                if (mode == ZSTD_e_continue && pending_io > 0 && write_pos != 0) {
                    memmove(out_buf, out_buf + write_pos, pending_io);
                    write_pos = 0;
                }
                if (mode != ZSTD_e_continue && remaining == 0 && input.pos == input.size) {
                    if (pending_io > 0) {
                        ssize_t written = write(fd, out_buf + write_pos, pending_io);
                        if (written > 0) current_log_size += written;
                        pending_io = 0;
                    }
                    fsync(fd);
                    last_flush = now;
                    finished = 1;

                    // 文件轮转逻辑
                    if (need_end_file && g_running == 1) {
                        ZSTD_CCtx_reset(cctx, ZSTD_reset_session_only);
                        fd = rotate_and_open_new_file(fd);
                        current_log_size = 0;
                    }
                } else if (input.pos == input.size) {
                    finished = 1;
                } else if (output.pos == 0) {
                    mode = ZSTD_e_flush; 
                }
            }
            pthread_mutex_lock(&g_rb.mutex); // 重新拿锁
        }
    }
    
    pthread_mutex_unlock(&g_rb.mutex);
    DEBUG_STEP("后台压缩线程正在收尾退出...");
    ZSTD_freeCCtx(cctx);
    if(fd >= 0) { fsync(fd); close(fd); }
    free(out_buf);
    free(in_raw);
    return NULL;
}


// ==========================================
// IPC 通讯保持原样
// ==========================================
int setup_ipc_server()
{
    DEBUG_STEP("开始创建 Unix Domain Socket 服务器");
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    unlink(SOCKET_PATH);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }

    if (listen(sock, 5) < 0) {
        close(sock);
        return -1;
    }
    fcntl(sock, F_SETFL, O_NONBLOCK);
    DEBUG_STEP("IPC 服务器创建成功, fd: %d", sock);
    return sock;
}

void handle_ipc_command(int server_sock)
{
    int client_sock = accept(server_sock, NULL, NULL);
    if (client_sock < 0) return;

    char buffer[256];
    memset(buffer, 0, sizeof(buffer));
    int len = recv(client_sock, buffer, sizeof(buffer) - 1, 0);
    
    if (len > 0) {
        buffer[strcspn(buffer, "\r\n")] = 0; 
        
        char* target_label = buffer;
        char* colon1 = strchr(target_label, ':');
        if (!colon1) { goto error_out; }
        *colon1 = '\0';
        
        char* tag = colon1 + 1;
        char* colon2 = strchr(tag, ':');
        if (!colon2) { goto error_out; }
        *colon2 = '\0';
        
        char* prio = colon2 + 1;

        if (strlen(target_label) == 0 || strlen(tag) == 0 || strlen(prio) == 0) {
            goto error_out;
        }

        int numeric_prio = 2; 
        switch (prio[0]) {
            case 'V': numeric_prio = 2; break;
            case 'D': numeric_prio = 3; break;
            case 'I': numeric_prio = 4; break;
            case 'W': numeric_prio = 5; break;
            case 'E': numeric_prio = 6; break;
            case 'F': numeric_prio = 7; break;
            case 'S': numeric_prio = 8; break; 
            default:  numeric_prio = 2; break; 
        }

        int found = 0;
        // 【完全还原你的核心逻辑：叠加原厂过滤器】
        for (int i = 0; i < g_dev_count; i++) {
            if (strcmp(g_inputs[i].label, target_label) == 0 || 
               (strcmp(target_label, "system") == 0 && strcmp(g_inputs[i].label, "main") == 0)) {
                
                found = 1;
                g_inputs[i].filter_level = numeric_prio;

                if (g_inputs[i].local_format) {
                    char filter_str[64];
                    snprintf(filter_str, sizeof(filter_str), "%s:%s", tag, prio);
                    android_log_addFilterString(g_inputs[i].local_format, filter_str);

                    if (strcmp(tag, "*") != 0) {
                        char fallback_prio = 'V';
                        switch (g_inputs[i].filter_level) {
                            case 2: fallback_prio = 'V'; break;
                            case 3: fallback_prio = 'D'; break;
                            case 4: fallback_prio = 'I'; break;
                            case 5: fallback_prio = 'W'; break;
                            case 6: fallback_prio = 'E'; break;
                            case 7: fallback_prio = 'F'; break;
                            case 8: fallback_prio = 'S'; break;
                        }
                        char filter_all[16];
                        snprintf(filter_all, sizeof(filter_all), "*:%c", fallback_prio);
                        android_log_addFilterString(g_inputs[i].local_format, filter_all);
                    }
                }
                
                (void)send(client_sock, "OK\n", 3, 0);
                printf("[IPC-SUCCESS] 通道 %s 原厂过滤器成功叠加规则 -> %s:%s\n", 
                       g_inputs[i].label, tag, prio);
                fflush(stdout);
                break;
            }
        }
        
        if (!found) {
            (void)send(client_sock, "ERROR_NOT_FOUND\n", 16, 0);
        }
        close(client_sock);
        return;
    }

error_out:
    (void)send(client_sock, "ERROR_BAD_FORMAT\n", 17, 0);
    close(client_sock);
}


// 安全退出信号
void sig_exit_handler(int sig) {
    const char msg[] = "\n[SIGNAL] 准备优雅退出...\n";
    (void)write(STDERR_FILENO, msg, sizeof(msg) - 1);
    g_running = 0; 
    // 立即唤醒正在睡觉的压缩线程让其收尾
    pthread_cond_broadcast(&g_rb.cond);
}

static int config_handler(void* user, const char* section, const char* name, const char* value)
{
    app_config_t* pconfig = (app_config_t*)user;

    // 匹配 global 节点
    if (strcmp(section, "global") == 0) {
        DEBUG_STEP("1");
        if (strcmp(name, "nand_base_path") == 0) {
            DEBUG_STEP("2");
            strncpy(pconfig->nand_base_path, value, sizeof(pconfig->nand_base_path) - 1);
            pconfig->nand_base_path[sizeof(pconfig->nand_base_path) - 1] = '\0';
        } 
        else if (strcmp(name, "index_file_path") == 0) {
            DEBUG_STEP("3");
            strncpy(pconfig->index_file_path, value, sizeof(pconfig->index_file_path) - 1);
            pconfig->index_file_path[sizeof(pconfig->index_file_path) - 1] = '\0';
        } 
        else if (strcmp(name, "max_rotated_logs") == 0) {
            DEBUG_STEP("4");
            pconfig->max_rotated_logs = atoi(value);
        }
        else if (strcmp(name, "log_rotate_size_bytes") == 0) {
            DEBUG_STEP("5");
            pconfig->log_rotate_size_bytes = (off_t)atol(value);
        }
    } else if (strstr(section, "_filter") != NULL) {
        DEBUG_STEP("6");
        char target_label[32];
        if (sscanf(section, "%31[^_]_filter", target_label) == 1) {
            
            // 分配一个新规则节点
            filter_rule_t* new_rule = (filter_rule_t*)malloc(sizeof(filter_rule_t));
            if (new_rule) {
                strncpy(new_rule->channel, target_label, sizeof(new_rule->channel) - 1);
                new_rule->channel[sizeof(new_rule->channel) - 1] = '\0';
                
                strncpy(new_rule->tag, name, sizeof(new_rule->tag) - 1);
                new_rule->tag[sizeof(new_rule->tag) - 1] = '\0';
                
                strncpy(new_rule->level, value, sizeof(new_rule->level) - 1);
                new_rule->level[sizeof(new_rule->level) - 1] = '\0';
                
                // 头插法放入集装箱的 filters 链表里
                new_rule->next = pconfig->filters;
                pconfig->filters = new_rule;
            }
        }
    }
    return 1; // 继续解析下一行
}


int main(int argc, char **argv) 
{
    app_config_t init_config = {
        .nand_base_path = "/var/log/android_combined.log",
        .index_file_path = "/var/log/log_index.txt",
        .max_rotated_logs = 100,
        .log_rotate_size_bytes = MAX_FILE_SIZE,
        .filters = NULL
    };

    g_inputs[0] = (log_input_t){"/dev/log_main", "main", -1, 2, NULL};
    g_inputs[1] = (log_input_t){"/dev/log_radio", "radio", -1, 2, NULL};
    for (int i = 0; i < g_dev_count; i++) {
        g_inputs[i].local_format = android_log_format_new();
        android_log_setPrintFormat(g_inputs[i].local_format, FORMAT_THREADTIME);
        android_log_addFilterString(g_inputs[i].local_format, "*:V");
    }

    if (ini_parse("/media/logger.ini", config_handler, &init_config) < 0) {
        DEBUG_STEP("[-] 无法加载配置文件，将使用默认配置运行");
    }
    
    strncpy(g_out.nand_base_path, init_config.nand_base_path, 255);
    strncpy(g_out.index_file_path, init_config.index_file_path, 255);
    g_out.max_rotated_logs = init_config.max_rotated_logs;
    g_out.log_rotate_size_bytes = init_config.log_rotate_size_bytes;
    g_out.current_index = read_current_index(g_out.index_file_path);

    filter_rule_t* curr = init_config.filters;
    while (curr != NULL)
    {
        for (int i = 0; i < g_dev_count; i++)
        {
            if (strcmp(g_inputs[i].label, curr->channel) == 0 && g_inputs[i].local_format)
            {
                char filter_str[128];
                snprintf(filter_str, sizeof(filter_str), "%s:%s", curr->tag, curr->level);
                android_log_addFilterString(g_inputs[i].local_format, filter_str);
                DEBUG_STEP("[配置下发] 通道:%s 增加过滤规则:%s", curr->channel, filter_str);
                break;
            }
        }
        filter_rule_t* temp = curr;
        curr = curr->next;
        free(temp);
    }
    init_config.filters = NULL; 

    DEBUG_STEP("======= 配置初始化完毕，聚合日志程序正式启动 =======");

    // 信号注册
    struct sigaction sa;
    sa.sa_handler = sig_exit_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; 
    sigaction(SIGTERM, &sa, NULL); 
    sigaction(SIGINT,  &sa, NULL);

    // IPC 服务端省略实现调用
    // g_server_sock = setup_ipc_server();
    int max_fd = g_server_sock;

    for (int i = 0; i < g_dev_count; i++) {
        g_inputs[i].read_fd = open(g_inputs[i].device_path, O_RDONLY | O_NONBLOCK);
        if (g_inputs[i].read_fd > max_fd) max_fd = g_inputs[i].read_fd;
    }

    // ★★★ 启动后台压缩线程 ★★★
    pthread_t comp_tid;
    pthread_create(&comp_tid, NULL, compression_thread, NULL);

    fd_set read_set;
    unsigned char read_buffer[LOGGER_ENTRY_MAX_LEN + 1];

    DEBUG_STEP("======= 进入 Select 监听主循环 =======");

    while (g_running) {
        FD_ZERO(&read_set);
        
        if (g_server_sock >= 0)
            FD_SET(g_server_sock, &read_set);
        
        for (int i = 0; i < g_dev_count; i++) {
            if (g_inputs[i].read_fd >= 0)
                FD_SET(g_inputs[i].read_fd, &read_set);
        }
        
        if (select(max_fd + 1, &read_set, NULL, NULL, NULL) < 0)
        {
            if (errno == EINTR) continue; 
            break;
        }

        if (g_server_sock >= 0 && FD_ISSET(g_server_sock, &read_set)) {
            handle_ipc_command(g_server_sock);
        }

        for (int i = 0; i < g_dev_count; i++) {
            if (g_inputs[i].read_fd >= 0 && FD_ISSET(g_inputs[i].read_fd, &read_set)) {
                
                int ret = read(g_inputs[i].read_fd, read_buffer, LOGGER_ENTRY_MAX_LEN);
                if (ret <= 0) continue;

                read_buffer[ret] = '\0';
                struct logger_entry* buf_entry = (struct logger_entry*)read_buffer;
                AndroidLogEntry log_entry;
                
                if (android_log_processLogBuffer(buf_entry, &log_entry) < 0) continue;

                if (g_inputs[i].local_format && 
                    android_log_shouldPrintLine(g_inputs[i].local_format, log_entry.tag, log_entry.priority)) {
                    
                    // ★★★ 直接推入环形缓冲区 ★★★
                    // 没有文件 I/O 阻塞，瞬间执行完毕
                    log_format_and_push(g_inputs[i].local_format, &log_entry);
                }
            }
        }
    }

    // ===============================
    // 安全收尾逻辑
    // ===============================
    DEBUG_STEP("正在等待压缩线程清空队列并退出...");
    pthread_join(comp_tid, NULL); // 等待后台 ZSTD 线程安全结束

    for (int i = 0; i < g_dev_count; i++) {
        if (g_inputs[i].read_fd >= 0) close(g_inputs[i].read_fd);
    }
    
    if (g_server_sock >= 0) {
        close(g_server_sock);
        unlink(SOCKET_PATH);
    }

    DEBUG_STEP("程序安全退出！");
    return 0;
}

