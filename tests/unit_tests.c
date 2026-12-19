/* Unit tests for the pure helper modules: str, hash, parseconf. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "hash.h"
#include "parseconf.h"
#include "str.h"
#include "tunable.h"

static int g_failed;
static int g_checks;

#define CHECK(cond) do { \
	g_checks++; \
	if (!(cond)) { g_failed++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

/* ---- str ---------------------------------------------------------------- */

static void test_str_trim_crlf(void)
{
	char a[] = "abc\r\n";
	char b[] = "abc";
	char c[] = "\r\n\r\n";
	char d[] = "";
	str_trim_crlf(a); CHECK(strcmp(a, "abc") == 0);
	str_trim_crlf(b); CHECK(strcmp(b, "abc") == 0);
	str_trim_crlf(c); CHECK(strcmp(c, "") == 0);
	str_trim_crlf(d); CHECK(strcmp(d, "") == 0);		/* must not read str[-1] */
}

static void test_str_split(void)
{
	char l[32], r[32];

	str_split("STOR my file.txt", l, sizeof(l), r, sizeof(r), ' ');
	CHECK(strcmp(l, "STOR") == 0);
	CHECK(strcmp(r, "my file.txt") == 0);		/* split at the FIRST separator */

	str_split("NOOP", l, sizeof(l), r, sizeof(r), ' ');
	CHECK(strcmp(l, "NOOP") == 0);
	CHECK(strcmp(r, "") == 0);

	str_split("a=b=c", l, sizeof(l), r, sizeof(r), '=');
	CHECK(strcmp(l, "a") == 0 && strcmp(r, "b=c") == 0);

	str_split("=value", l, sizeof(l), r, sizeof(r), '=');
	CHECK(strcmp(l, "") == 0 && strcmp(r, "value") == 0);

	/* output buffers are bounded and always NUL terminated */
	char small_l[4], small_r[4];
	str_split("ABCDEFGH 12345678", small_l, sizeof(small_l), small_r, sizeof(small_r), ' ');
	CHECK(strcmp(small_l, "ABC") == 0);
	CHECK(strcmp(small_r, "123") == 0);
	str_split("ABCDEFGH", small_l, sizeof(small_l), small_r, sizeof(small_r), ' ');
	CHECK(strcmp(small_l, "ABC") == 0 && strcmp(small_r, "") == 0);

	/* canary after the buffer must stay untouched */
	char guard[8];
	memset(guard, 0x5a, sizeof(guard));
	str_split("0123456789 0123456789", guard, 4, r, sizeof(r), ' ');
	CHECK(guard[3] == '\0' && guard[4] == 0x5a);
}

static void test_str_all_space(void)
{
	char s[] = "  \t\r\n";
	CHECK(str_all_space("") == 1);
	CHECK(str_all_space(s) == 1);
	CHECK(str_all_space(" a ") == 0);
	CHECK(str_all_space(NULL) == 1);
	CHECK(strcmp(s, "  \t\r\n") == 0);			/* must not modify the string */
}

static void test_str_numbers(void)
{
	CHECK(str_tolonglong("0") == 0);
	CHECK(str_tolonglong("12345") == 12345);
	CHECK(str_tolonglong("9223372036854775807") == 9223372036854775807LL);
	CHECK(str_tolonglong("9223372036854775808") == -1);	/* overflow */
	CHECK(str_tolonglong("") == -1);
	CHECK(str_tolonglong("-5") == -1);
	CHECK(str_tolonglong("12a") == -1);
	CHECK(str_tolonglong(" 12") == -1);

	CHECK(str_octal_to_uint("0") == 0);
	CHECK(str_octal_to_uint("077") == 63);
	CHECK(str_octal_to_uint("022") == 18);
	CHECK(str_octal_to_uint("0789") == 0);			/* invalid digit */
	CHECK(str_octal_to_uint("") == 0);
}

static void test_yesno(void)
{
	char y[] = "yes", n[] = "NO", t[] = "1", z[] = "0", bad[] = "maybe";
	CHECK(yesno_to_int(y) == 1);
	CHECK(yesno_to_int(n) == 0);
	CHECK(yesno_to_int(t) == 1);
	CHECK(yesno_to_int(z) == 0);
	CHECK(yesno_to_int(bad) == -1);
}

static void test_str_upper(void)
{
	char s[] = "retr \xc3\xa9x";
	str_upper(s);
	CHECK(strncmp(s, "RETR ", 5) == 0);
}

/* ---- hash --------------------------------------------------------------- */

static unsigned int hf(unsigned int buckets, void *key)
{
	return (*(unsigned int *)key) % buckets;
}

static void test_hash(void)
{
	hash_t *h = hash_alloc(4, hf);		/* few buckets => long chains */
	CHECK(h != NULL);
	unsigned int k, v;

	for (k = 1; k <= 20; ++k)
	{
		v = k * 10;
		hash_add_entry(h, &k, sizeof(k), &v, sizeof(v));
	}
	for (k = 1; k <= 20; ++k)
	{
		unsigned int *p = hash_lookup_entry(h, &k, sizeof(k));
		CHECK(p != NULL && *p == k * 10);
	}
	k = 99;
	CHECK(hash_lookup_entry(h, &k, sizeof(k)) == NULL);

	/* remove head, middle and tail nodes of chains, then verify the rest is intact */
	unsigned int remove[] = { 20, 16, 12, 5, 1, 9, 13, 17 };
	for (size_t i = 0; i < sizeof(remove) / sizeof(remove[0]); ++i)
	{
		hash_free_entry(h, &remove[i], sizeof(unsigned int));
		CHECK(hash_lookup_entry(h, &remove[i], sizeof(unsigned int)) == NULL);
	}
	for (k = 1; k <= 20; ++k)
	{
		int removed = 0;
		for (size_t i = 0; i < sizeof(remove) / sizeof(remove[0]); ++i)
		{
			removed |= (remove[i] == k);
		}
		unsigned int *p = hash_lookup_entry(h, &k, sizeof(k));
		CHECK(removed ? p == NULL : (p != NULL && *p == k * 10));
	}
	/* removing something that is not there is harmless; re-adding works */
	k = 20;
	hash_free_entry(h, &k, sizeof(k));
	v = 7;
	hash_add_entry(h, &k, sizeof(k), &v, sizeof(v));
	CHECK(*(unsigned int *)hash_lookup_entry(h, &k, sizeof(k)) == 7);
	for (k = 1; k <= 20; ++k)
	{
		hash_free_entry(h, &k, sizeof(k));
	}
	for (k = 1; k <= 20; ++k)
	{
		CHECK(hash_lookup_entry(h, &k, sizeof(k)) == NULL);
	}
}

/* ---- parseconf ---------------------------------------------------------- */

/* run parseconf_load_setting in a child; returns its exit status */
static int load_in_child(const char *line)
{
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0)
	{
		if (freopen("/dev/null", "w", stderr) == NULL)
		{
			_exit(99);
		}
		parseconf_load_setting(line);
		_exit(0);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void test_parseconf(void)
{
	parseconf_load_setting("listen_port=2121");
	CHECK(tunable_listen_port == 2121);
	parseconf_load_setting("  max_clients  =  17  ");
	CHECK(tunable_max_clients == 17);
	parseconf_load_setting("local_umask=077");
	CHECK(tunable_local_umask == 63);
	parseconf_load_setting("local_umask=022");
	CHECK(tunable_local_umask == 18);
	parseconf_load_setting("upload_max_rate=0");
	CHECK(tunable_upload_max_rate == 0);
	parseconf_load_setting("download_max_rate=4294967295");
	CHECK(tunable_download_max_rate == 4294967295u);
	parseconf_load_setting("pasv_enable=no");
	CHECK(tunable_pasv_enable == 0);
	parseconf_load_setting("pasv_enable=YES");
	CHECK(tunable_pasv_enable == 1);
	parseconf_load_setting("chroot_local_user=true");
	CHECK(tunable_chroot_local_user == 1);
	parseconf_load_setting("listen_address=127.0.0.1");
	CHECK(tunable_listen_address && strcmp(tunable_listen_address, "127.0.0.1") == 0);
	parseconf_load_setting("deny_file=/etc/a=b");		/* only the first '=' splits */
	CHECK(strcmp(tunable_deny_file, "/etc/a=b") == 0);

	/* invalid settings terminate the program with a non-zero status */
	CHECK(load_in_child("listen_port=99999999999") != 0);	/* out of range */
	CHECK(load_in_child("listen_port=abc") != 0);
	CHECK(load_in_child("listen_port=-1") != 0);
	CHECK(load_in_child("listen_port=") != 0);
	CHECK(load_in_child("no_equals_sign") != 0);
	CHECK(load_in_child("pasv_enable=maybe") != 0);
	CHECK(load_in_child("listen_address=999.1.1.1") != 0);
	CHECK(load_in_child("unknown_option=1") != 0);
	CHECK(load_in_child("max_clients=5") == 0);

	/* very long keys / values must not overflow anything */
	char longline[2000];
	memset(longline, 'k', sizeof(longline));
	longline[1500] = '=';
	longline[1999] = '\0';
	CHECK(load_in_child(longline) != 0);
}

int main(void)
{
	test_str_trim_crlf();
	test_str_split();
	test_str_all_space();
	test_str_numbers();
	test_yesno();
	test_str_upper();
	test_hash();
	test_parseconf();

	if (g_failed)
	{
		fprintf(stderr, "%d of %d checks FAILED\n", g_failed, g_checks);
		return 1;
	}
	printf("all %d checks passed\n", g_checks);
	return 0;
}
