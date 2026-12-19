#ifndef  _STR_H_
#define _STR_H_

void str_trim_crlf(char *str);

#include <stddef.h>

/* 以第一个 limit 字符切分；输出缓冲区带长度，保证 '\0' 结尾，过长则截断 */
void str_split(const char *str, char *left, size_t left_size,
	char *right, size_t right_size, char limit);

int str_all_space(const char *str);

void str_upper(char *str);

/* 严格十进制解析，非法返回 -1 */
long long str_tolonglong(const char *str);

unsigned int str_octal_to_uint(const char *str);

/* 把字符串yes或no转换成整形, 错误返回-1 */
int yesno_to_int(char *str);

#endif /*_STR_H_*/