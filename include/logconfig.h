#ifndef LOGCONFIG_H
#define LOGCONFIG_H


#define DEBUG_STEP(fmt, ...) do { \
    printf("[DEBUG-STEP][%s:%d]: " fmt "\n", __FUNCTION__, __LINE__, ##__VA_ARGS__); \
    fflush(stdout); \
} while(0)


#define RING_BUF_SIZE       (512 * 1024)            // 512KB 环形缓冲区
#define COMPRESS_THRESHOLD  (64 * 1024)             // 64KB 触发压缩
#define WRITE_BLOCK_SIZE    (4 * 1024)              // 4KB 对齐落盘
#define FLUSH_INTERVAL      60                      // 60秒强制落盘
#define MAX_FILE_SIZE       (2 * 1024 * 1024)       // 单个压缩文件 2MB 后轮转

#define XOR_KEY         0x1A

#define MAX_DEVICES     2
#define MAIN_LOG_DEV      "/dev/log_main"
#define RADIO_LOG_DEV     "/dev/log_radio"

#define SOCKET_PATH         "/tmp/my_logger_cmd.sock"

#define LOG_CONFIG_PATH     "/system/etc/mbtk/log_config.ini"

#define DEFAULT_LOG_PATH         "/data/log/android.log"
#define DEFAULT_LOG_INDEX_PATH   "/data/log/log_index.txt"
#define DEFAULT_ROTATE_NUMS     100
#define DEFAULT_ROTATE_SIZE     MAX_FILE_SIZE


#endif


