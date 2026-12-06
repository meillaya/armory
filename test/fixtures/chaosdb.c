/*
 * A tiny crash-consistency fixture for armory chaos.
 *
 * It is deliberately a real aarch64 binary with its own on-disk format: a
 * record is written to a temporary file, fsynced, and renamed into place. A
 * torn write or a crash before the rename leaves a file the checker can see.
 *
 *   chaosdb write DIR   two records, a.db and b.db, each write+fsync+rename
 *   chaosdb write2 DIR  two records in a.db, for the nth-write tests
 *   chaosdb loop DIR N  N records, f0.db .. f<N-1>.db (the 200-branch demo)
 *   chaosdb check DIR   verify both files; exit 1 and print CORRUPT on damage
 *   chaosdb check2 DIR  verify the two records write2 left in a.db
 *   chaosdb checkloop DIR N  verify the N files loop wrote
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define RECORD 4096u
#define MAGIC 0x43484f53u /* "CHOS" */
#define PAYLOAD (RECORD - 16u)

struct record {
	uint32_t magic;
	uint32_t length;
	uint32_t crc;
	uint32_t seq;
	unsigned char payload[PAYLOAD];
};

static uint32_t crc32(const unsigned char *data, size_t length)
{
	uint32_t crc = 0xffffffffu;
	size_t i;
	int bit;

	for (i = 0; i < length; i++) {
		crc ^= data[i];
		for (bit = 0; bit < 8; bit++)
			crc = (crc >> 1) ^ (0xedb88320u & (-(int32_t)(crc & 1)));
	}
	return ~crc;
}

static int write_all(int fd, const void *data, size_t length)
{
	const unsigned char *at = data;
	size_t done = 0;

	while (done < length) {
		ssize_t n = write(fd, at + done, length - done);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "chaosdb: write: %s\n", strerror(errno));
			return -1;
		}
		if (n == 0) {
			fprintf(stderr, "chaosdb: write returned 0\n");
			return -1;
		}
		done += (size_t)n;
	}
	return 0;
}

static int read_all(int fd, void *data, size_t length)
{
	unsigned char *at = data;
	size_t done = 0;

	while (done < length) {
		ssize_t n = read(fd, at + done, length - done);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		done += (size_t)n;
	}
	return 0;
}

static int make_record(struct record *record, uint32_t seq)
{
	uint32_t i;

	memset(record, 0, sizeof(*record));
	record->magic = MAGIC;
	record->length = sizeof(*record);
	record->seq = seq;
	for (i = 0; i < PAYLOAD; i++)
		record->payload[i] = (unsigned char)((i * 131u + seq * 17u) & 0xffu);
	record->crc = crc32((const unsigned char *)record + 16, PAYLOAD);
	return 0;
}

static int write_record(const char *dir, const char *name, const char *tmp, uint32_t seq)
{
	char path[512];
	char tmppath[512];
	struct record record;
	int fd;

	snprintf(tmppath, sizeof(tmppath), "%s/%s", dir, tmp);
	snprintf(path, sizeof(path), "%s/%s", dir, name);
	make_record(&record, seq);
	fd = open(tmppath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		fprintf(stderr, "chaosdb: open %s: %s\n", tmppath, strerror(errno));
		return -1;
	}
	if (write_all(fd, &record, sizeof(record)) < 0 ||
	    fsync(fd) < 0) {
		fprintf(stderr, "chaosdb: write/fsync %s: %s\n", tmppath, strerror(errno));
		close(fd);
		return -1;
	}
	if (close(fd) < 0 || rename(tmppath, path) < 0) {
		fprintf(stderr, "chaosdb: close/rename %s: %s\n", path, strerror(errno));
		return -1;
	}
	return 0;
}

static int check_file(const char *dir, const char *name)
{
	char path[512];
	struct record record;
	int fd;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		printf("CORRUPT %s (missing)\n", name);
		return -1;
	}
	if (read_all(fd, &record, sizeof(record)) < 0 ||
	    record.magic != MAGIC ||
	    record.length != sizeof(record) ||
	    record.crc != crc32((const unsigned char *)&record + 16, PAYLOAD)) {
		printf("CORRUPT %s\n", name);
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static int check2(const char *dir)
{
	char path[512];
	struct record record;
	int fd;
	int seq;

	snprintf(path, sizeof(path), "%s/a.db", dir);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		printf("CORRUPT a.db (missing)\n");
		return -1;
	}
	for (seq = 0; seq < 2; seq++) {
		uint32_t have = (uint32_t)seq;
		if (read_all(fd, &record, sizeof(record)) < 0 ||
		    record.magic != MAGIC ||
		    record.length != sizeof(record) ||
		    record.seq != have ||
		    record.crc != crc32((const unsigned char *)&record + 16, PAYLOAD)) {
			printf("CORRUPT a.db (record %d)\n", seq);
			close(fd);
			return -1;
		}
	}
	close(fd);
	return 0;
}


static int command_loop(const char *dir, int count)
{
	char name[64];
	char tmp[64];
	int i;

	for (i = 0; i < count; i++) {
		snprintf(name, sizeof(name), "f%d.db", i);
		snprintf(tmp, sizeof(tmp), "f%d.tmp", i);
		if (write_record(dir, name, tmp, (uint32_t)i) < 0)
			return 1;
	}
	printf("wrote %d records\n", count);
	return 0;
}

static int command_checkloop(const char *dir, int count)
{
	char name[64];
	int i;
	int rc = 0;

	for (i = 0; i < count; i++) {
		snprintf(name, sizeof(name), "f%d.db", i);
		if (check_file(dir, name) < 0)
			rc = 1;
	}
	if (rc == 0)
		printf("ok\n");
	return rc;
}

static int command_write2(const char *dir)
{
	char path[512];
	char tmppath[512];
	struct record record;
	int fd;
	uint32_t seq;

	snprintf(tmppath, sizeof(tmppath), "%s/a.tmp", dir);
	snprintf(path, sizeof(path), "%s/a.db", dir);
	fd = open(tmppath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		fprintf(stderr, "chaosdb: open %s: %s\n", tmppath, strerror(errno));
		return 1;
	}
	for (seq = 0; seq < 2; seq++) {
		make_record(&record, seq);
		if (write_all(fd, &record, sizeof(record)) < 0) {
			close(fd);
			return 1;
		}
	}
	if (fsync(fd) < 0 || close(fd) < 0 || rename(tmppath, path) < 0) {
		fprintf(stderr, "chaosdb: fsync/rename %s: %s\n", path, strerror(errno));
		return 1;
	}
	printf("wrote %s\n", path);
	return 0;
}

int main(int argc, char **argv)
{
	const char *command;
	const char *dir;
	int rc;

	if (argc < 3) {
		fprintf(stderr, "usage: chaosdb write|write2|loop|check|check2|checkloop DIR [N]\n");
		return 2;
	}
	command = argv[1];
	dir = argv[2];
	if (mkdir(dir, 0777) < 0 && errno != EEXIST) {
		fprintf(stderr, "chaosdb: mkdir %s: %s\n", dir, strerror(errno));
		return 2;
	}
	if (!strcmp(command, "write")) {
		if (write_record(dir, "a.db", "a.tmp", 1) < 0 ||
		    write_record(dir, "b.db", "b.tmp", 2) < 0)
			return 1;
		printf("wrote a.db b.db\n");
		return 0;
	}
	if (!strcmp(command, "write2"))
		return command_write2(dir);
	if (!strcmp(command, "loop")) {
		if (argc < 4) {
			fprintf(stderr, "chaosdb: loop DIR N\n");
			return 2;
		}
		return command_loop(dir, atoi(argv[3]));
	}
	if (!strcmp(command, "checkloop")) {
		if (argc < 4) {
			fprintf(stderr, "chaosdb: checkloop DIR N\n");
			return 2;
		}
		return command_checkloop(dir, atoi(argv[3]));
	}
	if (!strcmp(command, "check")) {
		rc = 0;
		if (check_file(dir, "a.db") < 0)
			rc = 1;
		if (check_file(dir, "b.db") < 0)
			rc = 1;
		if (rc == 0)
			printf("ok\n");
		return rc;
	}
	if (!strcmp(command, "check2")) {
		rc = check2(dir) < 0 ? 1 : 0;
		if (rc == 0)
			printf("ok\n");
		return rc;
	}
	fprintf(stderr, "chaosdb: unknown command %s\n", command);
	return 2;
}
