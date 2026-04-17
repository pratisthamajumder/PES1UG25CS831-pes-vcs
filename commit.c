#include <sys/stat.h>
#include <sys/types.h>

// commit.c — Commit creation and history traversal
//
// Commit object format (stored as text, one field per line):
//
//   tree <64-char-hex-hash>
//   parent <64-char-hex-hash>        ← omitted for the first commit
//   author <name> <unix-timestamp>
//   committer <name> <unix-timestamp>
//
//   <commit message>
//
// Note: there is a blank line between the headers and the message.

#include "commit.h"
#include "index.h"
#include "tree.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>

// Forward declarations (implemented in object.c)
int object_write(ObjectType type, const void *data, size_t len, ObjectID *id_out);
int object_read(const ObjectID *id, ObjectType *type_out, void **data_out, size_t *len_out);

// Parse raw commit data into a Commit struct.
int commit_parse(const void *data, size_t len, Commit *commit_out) {
    if (!data || !commit_out) return -1;

    memset(commit_out, 0, sizeof(*commit_out));

    const char *buf = (const char *)data;
    const char *end = buf + len;
    const char *p = buf;
    char hex[HASH_HEX_SIZE + 1];

    // tree line
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return -1;

    char line[512];
    size_t line_len = (size_t)(nl - p);
    if (line_len >= sizeof(line)) return -1;
    memcpy(line, p, line_len);
    line[line_len] = '\0';

    if (sscanf(line, "tree %64s", hex) != 1) return -1;
    if (hex_to_hash(hex, &commit_out->tree) != 0) return -1;
    p = nl + 1;

    // optional parent line
    nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return -1;
    line_len = (size_t)(nl - p);
    if (line_len >= sizeof(line)) return -1;
    memcpy(line, p, line_len);
    line[line_len] = '\0';

    if (strncmp(line, "parent ", 7) == 0) {
        if (sscanf(line, "parent %64s", hex) != 1) return -1;
        if (hex_to_hash(hex, &commit_out->parent) != 0) return -1;
        commit_out->has_parent = 1;
        p = nl + 1;

        nl = memchr(p, '\n', (size_t)(end - p));
        if (!nl) return -1;
        line_len = (size_t)(nl - p);
        if (line_len >= sizeof(line)) return -1;
        memcpy(line, p, line_len);
        line[line_len] = '\0';
    } else {
        commit_out->has_parent = 0;
    }

    // author line
    if (strncmp(line, "author ", 7) != 0) return -1;
    char author_buf[256];
    uint64_t ts;
    if (sscanf(line, "author %255[^\n]", author_buf) != 1) return -1;

    char *last_space = strrchr(author_buf, ' ');
    if (!last_space) return -1;
    ts = (uint64_t)strtoull(last_space + 1, NULL, 10);
    *last_space = '\0';

    snprintf(commit_out->author, sizeof(commit_out->author), "%s", author_buf);
    commit_out->timestamp = ts;
    p = nl + 1;

    // committer line
    nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return -1;
    line_len = (size_t)(nl - p);
    if (line_len >= sizeof(line)) return -1;
    memcpy(line, p, line_len);
    line[line_len] = '\0';
    if (strncmp(line, "committer ", 10) != 0) return -1;
    p = nl + 1;

    // blank line
    nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return -1;
    if (nl != p) return -1;   // must be empty line
    p = nl + 1;

    // message: copy exactly remaining bytes, trim one trailing '\n' if present
    size_t msg_len = (size_t)(end - p);
    if (msg_len > 0 && p[msg_len - 1] == '\n') {
        msg_len--;
    }

    size_t copy_len = msg_len;
    if (copy_len >= sizeof(commit_out->message)) {
        copy_len = sizeof(commit_out->message) - 1;
    }

    memcpy(commit_out->message, p, copy_len);
    commit_out->message[copy_len] = '\0';

    return 0;
}

// Serialize a Commit struct to the text format.
// Caller must free(*data_out).
int commit_serialize(const Commit *commit, void **data_out, size_t *len_out) {
    if (!commit || !data_out || !len_out) return -1;

    char tree_hex[HASH_HEX_SIZE + 1];
    char parent_hex[HASH_HEX_SIZE + 1];
    hash_to_hex(&commit->tree, tree_hex);

    size_t needed =
        strlen("tree \n") + HASH_HEX_SIZE +
        (commit->has_parent ? strlen("parent \n") + HASH_HEX_SIZE : 0) +
        strlen("author \n") + strlen(commit->author) + 32 +
        strlen("committer \n") + strlen(commit->author) + 32 +
        1 + strlen(commit->message) + 1 + 1;

    char *buffer = malloc(needed);
    if (!buffer) return -1;

    size_t offset = 0;
    int n = snprintf(buffer + offset, needed - offset, "tree %s\n", tree_hex);
    if (n < 0 || (size_t)n >= needed - offset) goto fail;
    offset += (size_t)n;

    if (commit->has_parent) {
        hash_to_hex(&commit->parent, parent_hex);
        n = snprintf(buffer + offset, needed - offset, "parent %s\n", parent_hex);
        if (n < 0 || (size_t)n >= needed - offset) goto fail;
        offset += (size_t)n;
    }

    n = snprintf(buffer + offset, needed - offset,
                 "author %s %" PRIu64 "\n",
                 commit->author, (uint64_t)commit->timestamp);
    if (n < 0 || (size_t)n >= needed - offset) goto fail;
    offset += (size_t)n;

    n = snprintf(buffer + offset, needed - offset,
                 "committer %s %" PRIu64 "\n",
                 commit->author, (uint64_t)commit->timestamp);
    if (n < 0 || (size_t)n >= needed - offset) goto fail;
    offset += (size_t)n;

    n = snprintf(buffer + offset, needed - offset, "\n%s\n", commit->message);
    if (n < 0 || (size_t)n >= needed - offset) goto fail;
    offset += (size_t)n;

    *data_out = buffer;
    *len_out = offset;
    return 0;

fail:
    free(buffer);
    return -1;
}

// Walk commit history from HEAD to the root.
int commit_walk(commit_walk_fn callback, void *ctx) {
    ObjectID id;
    if (head_read(&id) != 0) return -1;

    while (1) {
        ObjectType type;
        void *raw;
        size_t raw_len;
        if (object_read(&id, &type, &raw, &raw_len) != 0) return -1;
        if (type != OBJ_COMMIT) {
            free(raw);
            return -1;
        }

        Commit c;
        int rc = commit_parse(raw, raw_len, &c);
        free(raw);
        if (rc != 0) return -1;

        callback(&id, &c, ctx);

        if (!c.has_parent) break;
        id = c.parent;
    }
    return 0;
}

// Read the current HEAD commit hash.
int head_read(ObjectID *id_out) {
    FILE *f = fopen(HEAD_FILE, "r");
    if (!f) return -1;

    char line[512];
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return -1;
    }
    fclose(f);

    line[strcspn(line, "\r\n")] = '\0';

    char ref_path[512];
    if (strncmp(line, "ref: ", 5) == 0) {
        snprintf(ref_path, sizeof(ref_path), "%s/%s", PES_DIR, line + 5);
        f = fopen(ref_path, "r");
        if (!f) return -1;
        if (!fgets(line, sizeof(line), f)) {
            fclose(f);
            return -1;
        }
        fclose(f);
        line[strcspn(line, "\r\n")] = '\0';
    }

    return hex_to_hash(line, id_out);
}

// Update the current branch ref to point to a new commit atomically.
int head_update(const ObjectID *id) {
    if (!id) return -1;

    mkdir(".pes/refs", 0755);
    mkdir(".pes/refs/heads", 0755);

    char path[512];
    snprintf(path, sizeof(path), ".pes/refs/heads/main");

    char temp_path[512];
    snprintf(temp_path, sizeof(temp_path), "%s.tmp", path);

    FILE *f = fopen(temp_path, "w");
    if (!f) return -1;

    char hex[HASH_HEX_SIZE + 1];
    hash_to_hex(id, hex);

    if (fprintf(f, "%s\n", hex) < 0) {
        fclose(f);
        unlink(temp_path);
        return -1;
    }

    if (fflush(f) != 0) {
        fclose(f);
        unlink(temp_path);
        return -1;
    }

    int fd = fileno(f);
    if (fd >= 0 && fsync(fd) != 0) {
        fclose(f);
        unlink(temp_path);
        return -1;
    }

    if (fclose(f) != 0) {
        unlink(temp_path);
        return -1;
    }

    if (rename(temp_path, path) != 0) {
        unlink(temp_path);
        return -1;
    }

    return 0;
}

// Create a new commit from the current staging area.
int commit_create(const char *message, ObjectID *commit_id_out) {
    if (!message || !commit_id_out) return -1;

    ObjectID tree_id;
    if (tree_from_index(&tree_id) != 0) return -1;

    Commit commit;
    memset(&commit, 0, sizeof(commit));
    commit.tree = tree_id;

    ObjectID parent_id;
    if (head_read(&parent_id) == 0) {
        commit.parent = parent_id;
        commit.has_parent = 1;
    } else {
        commit.has_parent = 0;
    }

    snprintf(commit.author, sizeof(commit.author), "%s", pes_author());
    snprintf(commit.message, sizeof(commit.message), "%s", message);
    commit.timestamp = (uint64_t)time(NULL);

    void *buffer = NULL;
    size_t len = 0;
    if (commit_serialize(&commit, &buffer, &len) != 0) return -1;

    if (object_write(OBJ_COMMIT, buffer, len, commit_id_out) != 0) {
        free(buffer);
        return -1;
    }

    free(buffer);

    if (head_update(commit_id_out) != 0) return -1;

    return 0;
}