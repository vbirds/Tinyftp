#include "hash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct hash_node
{
	void *key;
	void *value;
	struct hash_node *prev;
	struct hash_node *next;
} hash_node_t;

struct hash
{
	unsigned int buckets;  /* 桶的个数 */
	hashfunc_t hash_func;  /* 哈希函数 */
	hash_node_t **nodes;   /* 哈希桶数组 */
};

/* 得到桶 */
static hash_node_t **hash_get_bucket(hash_t *hash, void *key)
{
	unsigned int bucket = hash->hash_func(hash->buckets, key);
	if (bucket >= hash->buckets)
	{
		fprintf(stderr, "bad bucket lookup\n");
		exit(EXIT_FAILURE);
	}

	return &(hash->nodes[bucket]);
}

static hash_node_t *hash_get_node_by_key(hash_t *hash, void *key, unsigned int key_size)
{
	hash_node_t *node = *hash_get_bucket(hash, key);

	while (node != NULL && memcmp(node->key, key, key_size) != 0)
	{
		node = node->next;
	}

	return node;
}

hash_t *hash_alloc(unsigned int buckets, hashfunc_t hash_func)
{
	hash_t *hash = (hash_t *)malloc(sizeof(*hash));
	if (hash == NULL)
	{
		return NULL;
	}

	hash->buckets = buckets;
	hash->hash_func = hash_func;
	hash->nodes = (hash_node_t **)calloc(buckets, sizeof(hash_node_t *));
	if (hash->nodes == NULL)
	{
		free(hash);
		return NULL;
	}

	return hash;
}

void *hash_lookup_entry(hash_t *hash, void *key, unsigned int key_size)
{
	hash_node_t *node = hash_get_node_by_key(hash, key, key_size);
	if (node == NULL)
	{
		return NULL;
	}

	return node->value;
}

void hash_add_entry(hash_t *hash, void *key, unsigned int key_size,
	void *value, unsigned int value_size)
{
	if (hash_lookup_entry(hash, key, key_size))
	{
		fprintf(stderr, "duplicate hash key\n");
		return;
	}

	hash_node_t *node = (hash_node_t *)malloc(sizeof(hash_node_t));
	if (node == NULL)
	{
		return;
	}
	node->key = malloc(key_size);
	node->value = malloc(value_size);
	if (node->key == NULL || node->value == NULL)
	{
		free(node->key);
		free(node->value);
		free(node);
		return;
	}
	memcpy(node->key, key, key_size);
	memcpy(node->value, value, value_size);
	node->prev = NULL;

	/* 头插法：把新节点插入到链表头部 */
	hash_node_t **bucket = hash_get_bucket(hash, key);
	node->next = *bucket;
	if (*bucket != NULL)
	{
		(*bucket)->prev = node;
	}
	*bucket = node;
}

void hash_free_entry(hash_t *hash, void *key, unsigned int key_size)
{
	hash_node_t *node = hash_get_node_by_key(hash, key, key_size);
	if (node == NULL)
	{
		return;
	}

	/* 先把节点从链表摘下，再释放内存 */
	if (node->prev != NULL)
	{
		node->prev->next = node->next;
	}
	else
	{
		*hash_get_bucket(hash, key) = node->next;
	}
	if (node->next != NULL)
	{
		node->next->prev = node->prev;
	}

	free(node->key);
	free(node->value);
	free(node);
}
