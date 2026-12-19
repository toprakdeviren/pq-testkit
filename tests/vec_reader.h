#ifndef PQTK_VEC_READER_H
#define PQTK_VEC_READER_H

/*
 * Minimal zero-dependency C11 reader for key=value .vec files separated by blank lines.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define PQTK_VEC_MAX_FIELDS 16

typedef struct {
    char *key;
    char *val;
} pqtk_vec_field_t;

typedef struct {
    pqtk_vec_field_t fields[PQTK_VEC_MAX_FIELDS];
    size_t count;
} pqtk_vec_record_t;

/* Read next non-empty record from fp. Returns 1 on record, 0 on EOF, -1 on error. */
int pqtk_vec_next(FILE *fp, pqtk_vec_record_t *rec);

/* Free memory owned by rec. */
void pqtk_vec_free(pqtk_vec_record_t *rec);

/* Lookup string value by key (NULL if missing). */
const char *pqtk_vec_get(const pqtk_vec_record_t *rec, const char *key);

/* Decode hex string into newly malloc'd buffer (*out_len bytes). Returns 0 on success, -1 on error. */
int pqtk_hex_decode_alloc(const char *hex, uint8_t **out_buf, size_t *out_len);

#endif /* PQTK_VEC_READER_H */
