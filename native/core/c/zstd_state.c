#define ZSTD_STATIC_LINKING_ONLY
#define ZSTD_DISABLE_DEPRECATE_WARNINGS
#include <string.h>
#include "zstd.h"
#include "decompress/zstd_decompress_internal.h"

typedef struct {
    ZSTD_entropyDTables_t entropy;
    U32 litEntropy;
    U32 fseEntropy;
} szip_zstd_state;

static void copy_table(ZSTD_seqSymbol* dst, const ZSTD_seqSymbol* src, unsigned max_log)
{
    const ZSTD_seqSymbol_header* h = (const ZSTD_seqSymbol_header*)(const void*)src;
    unsigned log = h->tableLog > max_log ? max_log : h->tableLog;
    memmove(dst, src, sizeof(ZSTD_seqSymbol) * (1 + ((size_t)1 << log)));
}

int szip_zstd_layout_ok(void)
{
    ZSTD_DCtx* d = ZSTD_createDCtx();
    size_t s;
    if (d == NULL) return 0;
    s = ZSTD_sizeof_DCtx(d);
    ZSTD_freeDCtx(d);
    return s == sizeof(ZSTD_DCtx);
}

size_t szip_zstd_state_size(void) { return sizeof(szip_zstd_state); }

void szip_zstd_save(const ZSTD_DCtx* d, void* out)
{
    szip_zstd_state* s = (szip_zstd_state*)out;
    memcpy(&s->entropy, &d->entropy, sizeof(d->entropy));
    copy_table(s->entropy.LLTable, d->LLTptr, LLFSELog);
    copy_table(s->entropy.OFTable, d->OFTptr, OffFSELog);
    copy_table(s->entropy.MLTable, d->MLTptr, MLFSELog);
    memmove(s->entropy.hufTable, d->HUFptr, sizeof(s->entropy.hufTable));
    s->litEntropy = d->litEntropy;
    s->fseEntropy = d->fseEntropy;
}

void szip_zstd_load(ZSTD_DCtx* d, const void* in)
{
    const szip_zstd_state* s = (const szip_zstd_state*)in;
    memcpy(&d->entropy, &s->entropy, sizeof(d->entropy));
    d->LLTptr = d->entropy.LLTable;
    d->MLTptr = d->entropy.MLTable;
    d->OFTptr = d->entropy.OFTable;
    d->HUFptr = d->entropy.hufTable;
    d->litEntropy = s->litEntropy;
    d->fseEntropy = s->fseEntropy;
}

ZSTD_DCtx* szip_zstd_create(void) { return ZSTD_createDCtx(); }
void szip_zstd_free(ZSTD_DCtx* d) { ZSTD_freeDCtx(d); }
size_t szip_zstd_begin(ZSTD_DCtx* d) { return ZSTD_decompressBegin(d); }
size_t szip_zstd_block(ZSTD_DCtx* d, void* dst, size_t cap, const void* src, size_t n) { return ZSTD_decompressBlock(d, dst, cap, src, n); }
size_t szip_zstd_insert(ZSTD_DCtx* d, const void* p, size_t n) { return ZSTD_insertBlock(d, p, n); }
unsigned szip_zstd_is_error(size_t r) { return ZSTD_isError(r); }
const char* szip_zstd_error(size_t r) { return ZSTD_getErrorName(r); }
