#include "str.h"
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>

/* 去掉字符串末尾的 \r \n（空串安全） */
void str_trim_crlf(char *str)
{
	size_t len = strlen(str);
	while (len > 0 && (str[len - 1] == '\r' || str[len - 1] == '\n'))
	{
		str[--len] = '\0';
	}
}

/*
 * 以第一个 limit 字符为界，把 str 分成 left / right 两部分。
 * 两个输出缓冲区都带长度，过长时截断，并保证以 '\0' 结尾。
 * 没有 limit 字符时，整个字符串放进 left，right 为空串。
 */
void str_split(const char *str, char *left, size_t left_size,
	char *right, size_t right_size, char limit)
{
	const char *p = strchr(str, limit);
	size_t llen = p ? (size_t)(p - str) : strlen(str);

	if (left_size > 0)
	{
		if (llen >= left_size)
		{
			llen = left_size - 1;
		}
		memcpy(left, str, llen);
		left[llen] = '\0';
	}
	if (right_size > 0)
	{
		size_t rlen = p ? strlen(p + 1) : 0;
		if (rlen >= right_size)
		{
			rlen = right_size - 1;
		}
		if (rlen > 0)
		{
			memcpy(right, p + 1, rlen);
		}
		right[rlen] = '\0';
	}
}

/* 判断字符串是否全为空白字符（不修改字符串） */
int str_all_space(const char *str)
{
	if (str == NULL)
	{
		return 1;
	}
	for (; *str; ++str)
	{
		if (!isspace((unsigned char)*str))
		{
			return 0;
		}
	}
	return 1;
}

void str_upper(char *str)
{
	for (; *str; ++str)
	{
		*str = (char)toupper((unsigned char)*str);
	}
}

/* 严格的十进制解析。非法（空串、非数字、负数、溢出）返回 -1 */
long long str_tolonglong(const char *str)
{
	char *end = NULL;
	long long num;

	if (str == NULL || !isdigit((unsigned char)str[0]))
	{
		return -1;
	}
	errno = 0;
	num = strtoll(str, &end, 10);
	if (errno != 0 || *end != '\0' || num < 0)
	{
		return -1;
	}
	return num;
}

/* 八进制字符串（如 "077"）转无符号整数，非法返回 0 */
unsigned int str_octal_to_uint(const char *str)
{
	char *end = NULL;
	unsigned long num;

	errno = 0;
	num = strtoul(str, &end, 8);
	if (errno != 0 || end == str || *end != '\0' || num > UINT_MAX)
	{
		return 0;
	}
	return (unsigned int)num;
}

int yesno_to_int(char *str)
{
	if (strcasecmp(str, "YES") == 0
		|| strcasecmp(str, "TRUE") == 0
		|| strcasecmp(str, "1") == 0)
	{
		return 1;
	}
	if (strcasecmp(str, "NO") == 0
		|| strcasecmp(str, "FALSE") == 0
		|| strcasecmp(str, "0") == 0)
	{
		return 0;
	}

	return -1;
}
