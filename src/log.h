#ifndef _LOG_H_
#define _LOG_H_

/* 日志输出到 stderr（带时间戳和进程号），可选同时写 syslog */
void log_open(int use_syslog);

/*
 * 输出一行日志。消息中的控制字符（如文件名里的换行）会被替换成 '?'，
 * 防止客户端通过文件名伪造日志行。
 */
void log_msg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /*_LOG_H_*/
