#include "vec_reader.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static char *read_line_alloc(FILE *fp, int *eof_flag) {
    size_t cap = 256;
    size_t len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        return NULL;
    }
    int c;
    while ((c = fgetc(fp)) != EOF) {
        if (len + 2 >= cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) {
                free(buf);
                return NULL;
            }
            buf = nb;
        }
        if (c == '\n') {
            break;
        }
        if (c != '\r') {
            buf[len++] = (char)c;
        }
    }
    if (c == EOF && len == 0) {
        free(buf);
        *eof_flag = 1;
        return NULL;
    }
    buf[len] = '\0';
    *eof_flag = 0;
    return buf;
}

static char *dup_str(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) {
        memcpy(p, s, n);
    }
    return p;
}

void pqtk_vec_free(pqtk_vec_record_t *rec) {
    for (size_t i = 0; i < rec->count; i++) {
        free(rec->fields[i].key);
        free(rec->fields[i].val);
    }
    rec->count = 0;
}

int pqtk_vec_next(FILE *fp, pqtk_vec_record_t *rec) {
    rec->count = 0;
    for (;;) {
        int eof = 0;
        char *line = read_line_alloc(fp, &eof);
        if (!line) {
            if (eof) {
                return rec->count > 0 ? 1 : 0;
            }
            pqtk_vec_free(rec);
            return -1;
        }
        if (line[0] == '#' || line[0] == '\0') {
            free(line);
            if (rec->count > 0) {
                return 1;
            }
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq || rec->count >= PQTK_VEC_MAX_FIELDS) {
            free(line);
            pqtk_vec_free(rec);
            return -1;
        }
        *eq = '\0';
        char *k = dup_str(line);
        char *v = dup_str(eq + 1);
        free(line);
        if (!k || !v) {
            free(k);
            free(v);
            pqtk_vec_free(rec);
            return -1;
        }
        rec->fields[rec->count].key = k;
        rec->fields[rec->count].val = v;
        rec->count++;
    }
}

const char *pqtk_vec_get(const pqtk_vec_record_t *rec, const char *key) {
    for (size_t i = 0; i < rec->count; i++) {
        if (strcmp(rec->fields[i].key, key) == 0) {
            return rec->fields[i].val;
        }
    }
    return NULL;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int pqtk_hex_decode_alloc(const char *hex, uint8_t **out_buf, size_t *out_len) {
    size_t slen = strlen(hex);
    if ((slen & 1u) != 0) {
        return -1;
    }
    size_t n = slen / 2;
    uint8_t *buf = (uint8_t *)malloc(n ? n : 1);
    if (!buf) {
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return -1;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_buf = buf;
    *out_len = n;
    return 0;
}
