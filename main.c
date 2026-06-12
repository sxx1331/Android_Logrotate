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
#include <zstd.h>
#include "ini.h"
#include "logconfig.h"
#include <logger.h>
#include <logprint.h>


typedef struct {
    char buffer[RING_BUF_SIZE+8192];
    size_t head;
    size_t tail;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
} LogRingBuffer;

LogRingBuffer g_rb = { 
    .head = 0,
    .tail = 0,
    .mutex = PTHREAD_MUTEX_INITIALIZER,
    .cond = PTHREAD_COND_INITIALIZER
};

static volatile sig_atomic_t g_running = 1;

static char g_version_info[512];
static int  g_need_write_header = 1;

typedef struct filter_rule {
    char channel[32];
    char tag[64];
    char level[16];
    struct filter_rule* next;
} filter_rule_t;

typedef struct {
    char nand_base_path[256];
    char index_file_path[256];
    int max_rotated_logs;
    off_t log_rotate_size_bytes;
    filter_rule_t* filters; 
} app_config_t;

typedef struct {
    const char* device_path;
    const char* label;
    int         read_fd;
    char        filter_level;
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

int read_current_index(const char* index_path)
{
    FILE* f = fopen(index_path, "r");
    int index = 0;
    if (f)
    {
        if (fscanf(f, "%d", &index) != 1)
            index = 0;
        fclose(f);
    }
    return index;
}

void save_current_index(const char* index_path, int index)
{
    FILE* f = fopen(index_path, "w");
    if (f)
    {
        fprintf(f, "%d\n", index);
        //fsync(fileno(f)); 
        fclose(f);
    }
}

void log_ring_buffer_write(const char* data, size_t len)
{
    if (data == NULL || len <= 0)
        return;

    pthread_mutex_lock(&g_rb.mutex);
    
    if (g_rb.tail - g_rb.head + len >= RING_BUF_SIZE)
    {
        pthread_mutex_unlock(&g_rb.mutex);
        DEBUG_STEP("warn: Ring buffer full, dropping logs (%zu bytes)", len);
        return; 
    }

    size_t offsetTail = g_rb.tail % RING_BUF_SIZE;
    char * pTail = g_rb.buffer + offsetTail;
    size_t first_part = RING_BUF_SIZE - offsetTail;
    
    if (first_part < len)
    {
        memcpy(pTail, data, first_part);
        memcpy(g_rb.buffer, data+first_part, len - first_part);
    }
    else
         memcpy(pTail, data, len);
    
    g_rb.tail += len;
    
    if ((g_rb.tail - g_rb.head) >= COMPRESS_THRESHOLD)
        pthread_cond_signal(&g_rb.cond);

    pthread_mutex_unlock(&g_rb.mutex);
}

#define LYNQ_TIMES_MAX 100
void log_format_and_push(AndroidLogFormat* format, AndroidLogEntry* entry)
{
    if (!entry) 
        return;

    static unsigned int time_index = 0;
    char timeBuf[64];
    char tmpBuf[128];
    char defaultBuffer[LOGGER_ENTRY_MAX_LEN];

    struct tm tm_info;
    localtime_r((const time_t*)&entry->tv_sec, &tm_info);

    if (time_index++ % LYNQ_TIMES_MAX == 0)
        strftime(timeBuf, sizeof(timeBuf), "%Y-%m-%d %H:%M:%S", &tm_info);
    else
        strftime(timeBuf, sizeof(timeBuf), "%M:%S", &tm_info);

    snprintf(tmpBuf, sizeof(tmpBuf), "%s.%03ld", timeBuf, entry->tv_nsec / 1000000);

    char prio_char = 'V';
    switch (entry->priority) {
        case 2: prio_char = 'V'; break;
        case 3: prio_char = 'D'; break;
        case 4: prio_char = 'I'; break;
        case 5: prio_char = 'W'; break;
        case 6: prio_char = 'E'; break;
        case 7: prio_char = 'F'; break;
        case 8: prio_char = 'S'; break;
        default: prio_char = 'U'; break;
    }


    int msg_len = entry->messageLen;
    const char* msg_ptr = entry->message;
    
    if (msg_len > 0 && msg_ptr[msg_len - 1] == '\n')
    {
        msg_len--;
        if (msg_len > 0 && msg_ptr[msg_len - 1] == '\r') 
            msg_len--;
    }

    int totalLen = snprintf(defaultBuffer, sizeof(defaultBuffer),
                            "%s %d %c/%s: %.*s\n", 
                            tmpBuf, 
                            entry->pid, 
                            prio_char, 
                            entry->tag ? entry->tag : "Unknown", 
                            msg_len, 
                            msg_ptr);

    if (totalLen >= (int)sizeof(defaultBuffer))
    {
        totalLen = sizeof(defaultBuffer) - 1;
        DEBUG_STEP("ZSTD 越界啦");
    }

    if (totalLen > 0)
        log_ring_buffer_write(defaultBuffer, totalLen);
}


int rotate_and_open_new_file(int old_fd)
{
    if (old_fd >= 0)
    {
        fsync(old_fd);
        close(old_fd);
    }

    g_out.current_index++;
    if (g_out.current_index > g_out.max_rotated_logs)
        g_out.current_index = 1;
    save_current_index(g_out.index_file_path, g_out.current_index);

    char nand_target[512];
    snprintf(nand_target, sizeof(nand_target), "%s-%d.zst", g_out.nand_base_path, g_out.current_index);
    DEBUG_STEP("Log rotation, opening new file: %s", nand_target);
    return open(nand_target, O_CREAT | O_WRONLY | O_TRUNC, 0664);
}

void* compression_thread(void* arg)
{
    (void)arg;
    DEBUG_STEP("ZSTD background compression thread started");
    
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

    while (g_running == 1)
    {
        size_t current_len = g_rb.tail - g_rb.head;
        
        if (current_len < COMPRESS_THRESHOLD && g_running == 1)
        {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += (FLUSH_INTERVAL - (time(NULL) - last_flush));
            pthread_cond_timedwait(&g_rb.cond, &g_rb.mutex, &ts);
        }

        current_len = g_rb.tail - g_rb.head;
        time_t now = time(NULL);
        int is_time_up = (now - last_flush >= FLUSH_INTERVAL) || (g_running == 0);
        int need_end_file = (g_running == 0) || (current_log_size > g_out.log_rotate_size_bytes);

        if (g_need_write_header || current_len >= COMPRESS_THRESHOLD || (is_time_up && current_len > 0) || need_end_file)
        {
            ZSTD_EndDirective mode = (need_end_file || is_time_up) ? ZSTD_e_end : (pending_io > 4000 ? ZSTD_e_flush : ZSTD_e_continue);
            size_t to_read = 0;

            if (g_need_write_header)
            {
                to_read = strlen(g_version_info);
                memcpy(in_raw, g_version_info, to_read);
                g_need_write_header = 0;
            }
            else
            {
                to_read = (current_len >= COMPRESS_THRESHOLD+8192) ? COMPRESS_THRESHOLD : current_len;
                if (to_read > 0)
                {
                    size_t offsetHead = g_rb.head % RING_BUF_SIZE;
                    if (offsetHead + to_read > RING_BUF_SIZE)
                    {
                        size_t first_part = RING_BUF_SIZE - offsetHead;
                        memcpy(in_raw, g_rb.buffer + offsetHead, first_part);
                        memcpy(in_raw + first_part, g_rb.buffer, to_read - first_part);
                    } 
                    else
                        memcpy(in_raw, g_rb.buffer + offsetHead, to_read);
                    g_rb.head += to_read;
                }
            }
            pthread_mutex_unlock(&g_rb.mutex);

            ZSTD_inBuffer input = { in_raw, to_read, 0 };
            int finished = 0;
            while (!finished)
            {
                ZSTD_outBuffer output = { out_buf + pending_io, out_buf_size - pending_io, 0 };
                size_t remaining = ZSTD_compressStream2(cctx, &output, &input, mode);
                pending_io += output.pos;
                // 4K 对齐落盘
                int write_pos = 0;
                while (pending_io >= WRITE_BLOCK_SIZE)
                {
                    ssize_t written = write(fd, out_buf + write_pos, WRITE_BLOCK_SIZE);
                    if (written > 0)
                    {
                        write_pos += written;
                        current_log_size += written;
                        pending_io -= written;
                    }
                }
                
                if (mode == ZSTD_e_continue && pending_io > 0 && write_pos != 0)
                {
                    memmove(out_buf, out_buf + write_pos, pending_io);
                    write_pos = 0;
                }
                if (mode != ZSTD_e_continue && remaining == 0 && input.pos == input.size)
                {
                    if (pending_io > 0)
                    {
                        ssize_t written = write(fd, out_buf + write_pos, pending_io);
                        if (written > 0) 
                            current_log_size += written;
                        pending_io = 0;
                    }
                    fsync(fd);
                    last_flush = now;
                    finished = 1;
                    // 文件轮转逻辑
                    if (need_end_file && g_running == 1)
                    {
                        ZSTD_CCtx_reset(cctx, ZSTD_reset_session_only);
                        fd = rotate_and_open_new_file(fd);
                        current_log_size = 0;
                        g_need_write_header = 1;
                    }
                } 
                else if (input.pos == input.size)
                {
                    finished = 1;
                } 
                else if (output.pos == 0) 
                {
                    mode = ZSTD_e_flush; 
                }
            }
            pthread_mutex_lock(&g_rb.mutex);
        }
    }
    
    pthread_mutex_unlock(&g_rb.mutex);
    DEBUG_STEP("Background compression thread is wrapping up and exiting...");
    ZSTD_freeCCtx(cctx);
    if(fd >= 0) { fsync(fd); close(fd); }
    free(out_buf);
    free(in_raw);
    return NULL;
}

int setup_ipc_server()
{
    DEBUG_STEP("Starting to create Unix Domain Socket server");
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0) return -1;

    unlink(SOCKET_PATH);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0)
    {
        close(sock);
        return -1;
    }

    if (listen(sock, 5) < 0)
    {
        close(sock);
        return -1;
    }
    fcntl(sock, F_SETFL, O_NONBLOCK);
    DEBUG_STEP("IPC server created successfully, fd: %d", sock);
    return sock;
}

void handle_ipc_command(int server_sock)
{
    int client_sock = accept(server_sock, NULL, NULL);
    if (client_sock < 0)
        return;

    char buffer[256];
    memset(buffer, 0, sizeof(buffer));
    int len = recv(client_sock, buffer, sizeof(buffer) - 1, 0);

    if(len <= 0)
        return;
    
    buffer[strcspn(buffer, "\r\n")] = 0; 
    char* target_label = buffer;
    char* colon1 = strchr(target_label, ':');
    if (!colon1)
        goto error_out;
    *colon1 = '\0';
    
    char* tag = colon1 + 1;
    char* colon2 = strchr(tag, ':');
    if (!colon2)
        goto error_out;
    *colon2 = '\0';
    
    char* prio = colon2 + 1;
    if (strlen(target_label) == 0 || strlen(tag) == 0 || strlen(prio) == 0)
        goto error_out;
    char level_char = prio[0];
    if (level_char != 'V' && level_char != 'D' && level_char != 'I' && 
        level_char != 'W' && level_char != 'E' && level_char != 'F' && level_char != 'S')
        level_char = 'V'; 

    int found = 0;
    for (int i = 0; i < g_dev_count; i++)
    {
        if (strcmp(g_inputs[i].label, target_label) == 0)
        {
            found = 1;
            if (g_inputs[i].local_format)
            {
                if (strcmp(tag, "*") == 0)
                {
                    g_inputs[i].filter_level = level_char; 
                    char filter_str[16];
                    snprintf(filter_str, sizeof(filter_str), "*:%c", level_char);
                    android_log_addFilterString(g_inputs[i].local_format, filter_str);
                } 
                else 
                {
                    char filter_str[64];
                    snprintf(filter_str, sizeof(filter_str), "%s:%c", tag, level_char);
                    android_log_addFilterString(g_inputs[i].local_format, filter_str);
                    
                    char filter_all[16];
                    snprintf(filter_all, sizeof(filter_all), "*:%c", g_inputs[i].filter_level);
                    android_log_addFilterString(g_inputs[i].local_format, filter_all);
                }
            }
            (void)send(client_sock, "OK\n", 3, 0);
            printf("[IPC-SUCCESS] Channel %s applied filter rule -> %s:%c\n", g_inputs[i].label, tag, level_char);
            fflush(stdout);
            break;
        } 
    }
    if (!found)
        (void)send(client_sock, "ERROR_NOT_FOUND\n", 16, 0);
    close(client_sock);
    return;

error_out:
    (void)send(client_sock, "ERROR_BAD_FORMAT\n", 17, 0);
    close(client_sock);
}


void sig_exit_handler(int sig)
{
    const char msg[] = "\n[SIGNAL] Preparing for graceful shutdown...\n";
    int ret = write(STDERR_FILENO, msg, sizeof(msg) - 1);
    (void)ret;
    g_running = 0; 
    pthread_cond_broadcast(&g_rb.cond);
}

static int config_handler(void* user, const char* section, const char* name, const char* value)
{
    app_config_t* pconfig = (app_config_t*)user;

    if (strcmp(section, "global") == 0)
    {
        if (strcmp(name, "nand_base_path") == 0)
        {
            strncpy(pconfig->nand_base_path, value, sizeof(pconfig->nand_base_path) - 1);
            pconfig->nand_base_path[sizeof(pconfig->nand_base_path) - 1] = '\0';
        } 
        else if (strcmp(name, "index_file_path") == 0)
        {
            strncpy(pconfig->index_file_path, value, sizeof(pconfig->index_file_path) - 1);
            pconfig->index_file_path[sizeof(pconfig->index_file_path) - 1] = '\0';
        } 
        else if (strcmp(name, "max_rotated_logs") == 0)
        {
            pconfig->max_rotated_logs = atoi(value);
        }
        else if (strcmp(name, "log_rotate_size_bytes") == 0)
        {
            pconfig->log_rotate_size_bytes = (off_t)atol(value) * 1024;
        }
    } 
    else if (strstr(section, "_filter") != NULL)
    {
        char target_label[32];
        if (sscanf(section, "%31[^_]_filter", target_label) == 1)
        {
            filter_rule_t* new_rule = (filter_rule_t*)malloc(sizeof(filter_rule_t));
            if (new_rule)
            {
                strncpy(new_rule->channel, target_label, sizeof(new_rule->channel) - 1);
                new_rule->channel[sizeof(new_rule->channel) - 1] = '\0';
                
                strncpy(new_rule->tag, name, sizeof(new_rule->tag) - 1);
                new_rule->tag[sizeof(new_rule->tag) - 1] = '\0';
                
                strncpy(new_rule->level, value, sizeof(new_rule->level) - 1);
                new_rule->level[sizeof(new_rule->level) - 1] = '\0';
                new_rule->next = pconfig->filters;
                pconfig->filters = new_rule;
            }
        }
    }
    return 1;
}

static void xor_crypt(char *val)
{
    if (!val)
        return;
    for (int i = 0; val[i] != '\0'; i++)
        val[i] ^= XOR_KEY;
}

static void get_version_encrypted(char info_buf[])
{
    if(NULL == info_buf)
        return;
    FILE *fp = popen("serial_atcmd ati", "r");
    if (!fp)
        return;

    char line[128] = {0};
    char key[16] = {0};
    char encrypted_val[128] = {0};

    while (fgets(line, sizeof(line), fp))
    {

        if (strstr(line, "Revision:") || strstr(line, "IMEI:"))
        {
            if (strstr(line, "Revision:"))
                strcpy(key, "Revision");
            else
                strcpy(key, "IMEI");

            char *val = strchr(line, ':');
            if (val == NULL)
                continue;

            val++;
            val[strcspn(val, "\n\r")] = '\0';

            xor_crypt(val);

            snprintf(encrypted_val, sizeof(encrypted_val), "%s:%s\n", key, val);
            strcat(info_buf, encrypted_val);
        }

    }
    pclose(fp);
}

static void load_logger_config()
{
    app_config_t init_config = {
        .nand_base_path = DEFAULT_LOG_PATH,
        .index_file_path = DEFAULT_LOG_INDEX_PATH,
        .max_rotated_logs = DEFAULT_ROTATE_NUMS,
        .log_rotate_size_bytes = DEFAULT_ROTATE_SIZE,
        .filters = NULL
    };

    if (ini_parse(LOG_CONFIG_PATH, config_handler, &init_config) < 0)
        DEBUG_STEP("Failed to load config file, running with default configuration.");
    
    strncpy(g_out.nand_base_path, init_config.nand_base_path, 255);
    strncpy(g_out.index_file_path, init_config.index_file_path, 255);
    g_out.max_rotated_logs = init_config.max_rotated_logs;
    g_out.log_rotate_size_bytes = init_config.log_rotate_size_bytes;
    g_out.current_index = read_current_index(g_out.index_file_path);
    DEBUG_STEP("g_out.nand_base_path: %s", g_out.nand_base_path);
    DEBUG_STEP("g_out.index_file_path: %s", g_out.index_file_path);
    DEBUG_STEP("g_out.max_rotated_logs: %d", g_out.max_rotated_logs);
    DEBUG_STEP("g_out.log_rotate_size_bytes: %ld", (long)g_out.log_rotate_size_bytes);
    DEBUG_STEP("g_out.current_index: %d", g_out.current_index);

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
                DEBUG_STEP("[Config Applied] Channel: %s added filter rule: %s", curr->channel, filter_str);
                break;
            }
        }
        filter_rule_t* temp = curr;
        curr = curr->next;
        free(temp);
    }
    init_config.filters = NULL; 
    
    DEBUG_STEP("======= Configuration initialized, log aggregation program started =======");
}

int main(int argc, char **argv)
{
    g_inputs[0] = (log_input_t){RADIO_LOG_DEV, "radio", -1, 'V', NULL};
    g_inputs[1] = (log_input_t){MAIN_LOG_DEV, "main", -1, 'V', NULL};
    
    for (int i = 0; i < g_dev_count; i++)
    {
        g_inputs[i].local_format = android_log_format_new();
        android_log_setPrintFormat(g_inputs[i].local_format, FORMAT_THREADTIME);
        android_log_addFilterString(g_inputs[i].local_format, "*:V");
    }
    
    load_logger_config();
    get_version_encrypted(g_version_info);

    struct sigaction sa;
    sa.sa_handler = sig_exit_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; 
    sigaction(SIGTERM, &sa, NULL); 
    sigaction(SIGINT,  &sa, NULL);

    g_server_sock = setup_ipc_server();
    int max_fd = g_server_sock;

    for (int i = 0; i < g_dev_count; i++)
    {
        g_inputs[i].read_fd = open(g_inputs[i].device_path, O_RDONLY | O_NONBLOCK);
        if(g_inputs[i].read_fd > max_fd) 
            max_fd = g_inputs[i].read_fd;
    }

    pthread_t comp_tid;
    pthread_create(&comp_tid, NULL, compression_thread, NULL);

    fd_set read_set;
    unsigned char read_buffer[LOGGER_ENTRY_MAX_LEN + 1];

    DEBUG_STEP("======= Entering Select listen main loop =======");

    while (g_running)
    {
        FD_ZERO(&read_set);
        
        if (g_server_sock >= 0)
            FD_SET(g_server_sock, &read_set);
        
        for (int i = 0; i < g_dev_count; i++)
        {
            if (g_inputs[i].read_fd >= 0)
                FD_SET(g_inputs[i].read_fd, &read_set);
        }
        
        if (select(max_fd + 1, &read_set, NULL, NULL, NULL) < 0)
        {
            if (errno == EINTR) 
                continue; 
            break;
        }

        //IPC
        if (g_server_sock >= 0 && FD_ISSET(g_server_sock, &read_set))
            handle_ipc_command(g_server_sock);

        for (int i = 0; i < g_dev_count; i++)
        {
            if (g_inputs[i].read_fd >= 0 && FD_ISSET(g_inputs[i].read_fd, &read_set))
            {
                
                int ret = read(g_inputs[i].read_fd, read_buffer, LOGGER_ENTRY_MAX_LEN);
                if (ret <= 0) 
                    continue;

                read_buffer[ret] = '\0';
                struct logger_entry* buf_entry = (struct logger_entry*)read_buffer;
                AndroidLogEntry log_entry;
                
                if (android_log_processLogBuffer(buf_entry, &log_entry) < 0)
                    continue;

                if (g_inputs[i].local_format && 
                    android_log_shouldPrintLine(g_inputs[i].local_format, log_entry.tag, log_entry.priority))
                {
                    log_format_and_push(g_inputs[i].local_format, &log_entry);
                }
            }
        }
    }


    DEBUG_STEP("Waiting for compression thread to clear the queue and exit...");
    pthread_join(comp_tid, NULL);

    for (int i = 0; i < g_dev_count; i++)
    {
        if (g_inputs[i].read_fd >= 0) 
            close(g_inputs[i].read_fd);
    }
    
    if (g_server_sock >= 0)
    {
        close(g_server_sock);
        unlink(SOCKET_PATH);
    }

    DEBUG_STEP("Program safely exited!");
    return 0;
}



