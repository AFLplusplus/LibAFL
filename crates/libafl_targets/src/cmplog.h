#ifndef __LIBAFL_TARGETS_CMPLOG__
#define __LIBAFL_TARGETS_CMPLOG__

#include "common.h"
#include <stddef.h>

#ifdef _MSC_VER
  #define PACKED(__Declaration__) \
    __pragma(pack(push, 1)) __Declaration__ __pragma(pack(pop))
#else
  #define PACKED(__Declaration__) __Declaration__ __attribute__((__packed__))
#endif

#ifndef CMPLOG_MAP_W
  #define CMPLOG_MAP_W 65536
#endif
#ifndef CMPLOG_MAP_H
  #define CMPLOG_MAP_H 32
#endif

#define CMPLOG_RTN_LEN 32

#define CMPLOG_MAP_RTN_H \
  ((CMPLOG_MAP_H * sizeof(CmpLogInstruction)) / sizeof(CmpLogRoutine))

#define CMPLOG_MAP_RTN_EXTENDED_H                       \
  ((CMPLOG_MAP_H * sizeof(CmpLogInstructionExtended)) / \
   sizeof(CmpLogRoutineExtended))

#define CMPLOG_KIND_INS 0
#define CMPLOG_KIND_RTN 1

#define CMPLOG_EXT_HITS_MASK 0x003fu
#define CMPLOG_EXT_SHAPE_SHIFT 6u
#define CMPLOG_EXT_SHAPE_MASK 0x001fu
#define CMPLOG_EXT_TYPE_SHIFT 11u
#define CMPLOG_EXT_TYPE_MASK 0x0001u
#define CMPLOG_EXT_ATTR_SHIFT 12u
#define CMPLOG_EXT_ATTR_MASK 0x000fu
#define CMPLOG_EXT_HITS_MAX 63u
#define CMPLOG_EXT_HITS_WRAP 32u

typedef struct CmpLogHeader {
  uint16_t hits;
  uint8_t  shape;
  uint8_t  kind;
} CmpLogHeader;

// Explicit uint16_t storage with LSB-indexed bit helpers so layout matches
// Rust's `#[bitfield(u16)] AflppCmpLogHeader` on MSVC, GCC, Clang, LE, and BE:
// bits 0..=5: hits, bits 6..=10: shape, bit 11: type, bits 12..=15: attribute.
typedef struct CmpLogHeaderExtended {
  uint16_t raw;
} CmpLogHeaderExtended;

static inline uint16_t cmplog_ext_hdr_hits(CmpLogHeaderExtended h) {
  return (uint16_t)(h.raw & CMPLOG_EXT_HITS_MASK);
}
static inline uint16_t cmplog_ext_hdr_shape(CmpLogHeaderExtended h) {
  return (uint16_t)((h.raw >> CMPLOG_EXT_SHAPE_SHIFT) & CMPLOG_EXT_SHAPE_MASK);
}
static inline uint16_t cmplog_ext_hdr_type(CmpLogHeaderExtended h) {
  return (uint16_t)((h.raw >> CMPLOG_EXT_TYPE_SHIFT) & CMPLOG_EXT_TYPE_MASK);
}
static inline uint16_t cmplog_ext_hdr_attr(CmpLogHeaderExtended h) {
  return (uint16_t)((h.raw >> CMPLOG_EXT_ATTR_SHIFT) & CMPLOG_EXT_ATTR_MASK);
}
static inline CmpLogHeaderExtended cmplog_ext_hdr_pack(uint16_t hits,
                                                       uint16_t shape,
                                                       uint16_t type,
                                                       uint16_t attr) {
  CmpLogHeaderExtended h;
  h.raw =
      (uint16_t)((hits & CMPLOG_EXT_HITS_MASK) |
                 ((shape & CMPLOG_EXT_SHAPE_MASK) << CMPLOG_EXT_SHAPE_SHIFT) |
                 ((type & CMPLOG_EXT_TYPE_MASK) << CMPLOG_EXT_TYPE_SHIFT) |
                 ((attr & CMPLOG_EXT_ATTR_MASK) << CMPLOG_EXT_ATTR_SHIFT));
  return h;
}

typedef struct CmpLogInstruction {
  uint64_t v0;
  uint64_t v1;
  uint8_t  v0_is_const;
} CmpLogInstruction;

typedef PACKED(struct CmpLogInstructionExtended {
  uint64_t v0;
  uint64_t v0_128;
  uint64_t
      v0_256_0;  // u256 is unsupported by any compiler for now, so future use
  uint64_t v0_256_1;
  uint64_t v1;
  uint64_t v1_128;
  uint64_t v1_256_0;
  uint64_t v1_256_1;
  uint32_t occurrence;
  uint32_t unused;
}) CmpLogInstructionExtended;

typedef struct CmpLogRoutine {
  uint8_t v0[CMPLOG_RTN_LEN];
  uint8_t v1[CMPLOG_RTN_LEN];
  uint8_t v0_len;
  uint8_t v1_len;
} CmpLogRoutine;

typedef PACKED(struct CmpLogRoutineExtended {
  uint8_t  v0[CMPLOG_RTN_LEN];
  uint8_t  v1[CMPLOG_RTN_LEN];
  uint8_t  v0_len;
  uint8_t  v1_len;
  uint8_t  addr_attr;
  uint32_t occurrence;
  uint8_t  unused;
}) CmpLogRoutineExtended;

// Verify C/Rust ABI layout invariants at compile time.
typedef char libafl_cmplog_header_ext_size_assert
    [(sizeof(CmpLogHeaderExtended) == 2) ? 1 : -1];
typedef char libafl_cmplog_rtn_size_assert
    [(sizeof(CmpLogRoutine) == 2 * CMPLOG_RTN_LEN + 2) ? 1 : -1];
typedef char libafl_cmplog_ins_ext_size_assert
    [(sizeof(CmpLogInstructionExtended) == 72) ? 1 : -1];
typedef char libafl_cmplog_rtn_ext_size_assert
    [(sizeof(CmpLogRoutineExtended) == 72) ? 1 : -1];
typedef char libafl_cmplog_rtn_h_nonzero_assert
    [(CMPLOG_MAP_RTN_H > 0 && CMPLOG_MAP_RTN_EXTENDED_H > 0) ? 1 : -1];

typedef struct CmpLogMap {
  CmpLogHeader headers[CMPLOG_MAP_W];
  union {
    CmpLogInstruction operands[CMPLOG_MAP_W][CMPLOG_MAP_H];
    CmpLogRoutine     routines[CMPLOG_MAP_W][CMPLOG_MAP_RTN_H];
  } vals;
} CmpLogMap;

typedef struct CmpLogMapExtended {
  CmpLogHeaderExtended headers[CMPLOG_MAP_W];
  union {
    CmpLogInstructionExtended operands[CMPLOG_MAP_W][CMPLOG_MAP_H];
    CmpLogRoutineExtended     routines[CMPLOG_MAP_W][CMPLOG_MAP_RTN_EXTENDED_H];
  } vals;
  uint32_t site_ids[CMPLOG_MAP_W];
  uint16_t attributes[CMPLOG_MAP_W];
} CmpLogMapExtended;

typedef char libafl_cmplog_map_w_even_assert
    [(CMPLOG_MAP_W > 0 && (CMPLOG_MAP_W % 2) == 0) ? 1 : -1];
typedef char libafl_cmplog_map_ext_vals_offset_assert
    [(offsetof(CmpLogMapExtended, vals) ==
      CMPLOG_MAP_W * sizeof(CmpLogHeaderExtended))
         ? 1
         : -1];
typedef char libafl_cmplog_map_ext_site_ids_offset_assert
    [(offsetof(CmpLogMapExtended, site_ids) ==
      CMPLOG_MAP_W * sizeof(CmpLogHeaderExtended) +
          CMPLOG_MAP_W * CMPLOG_MAP_H * sizeof(CmpLogInstructionExtended))
         ? 1
         : -1];
typedef char libafl_cmplog_map_ext_attributes_offset_assert
    [(offsetof(CmpLogMapExtended, attributes) ==
      offsetof(CmpLogMapExtended, site_ids) + CMPLOG_MAP_W * sizeof(uint32_t))
         ? 1
         : -1];
typedef char libafl_cmplog_map_ext_size_assert
    [(sizeof(CmpLogMapExtended) ==
      offsetof(CmpLogMapExtended, attributes) + CMPLOG_MAP_W * sizeof(uint16_t))
         ? 1
         : -1];

extern CmpLogMap  libafl_cmplog_map;
extern CmpLogMap *libafl_cmplog_map_ptr;

extern CmpLogMapExtended  libafl_cmplog_map_extended;
extern CmpLogMapExtended *libafl_cmplog_map_extended_ptr;

extern uint8_t libafl_cmplog_enabled;

// Advance a 16-bit hit counter without wrapping back to 0 or freezing slots.
static inline uint16_t cmplog_next_hits_u16(uint16_t prev, uint16_t cap) {
  if (unlikely(prev == UINT16_MAX)) {
    return (uint16_t)(cap + (uint16_t)(65536u % (uint32_t)cap));
  }
  return (uint16_t)(prev + 1u);
}

// Advance a 6-bit hit counter within [32, 63] once full so `hits >= 32` stays
// true while ring-buffer slots 0..31 continue rotating seamlessly.
static inline uint16_t cmplog_next_hits_u6(uint16_t prev) {
  if (unlikely(prev >= CMPLOG_EXT_HITS_MAX)) {
    return (uint16_t)CMPLOG_EXT_HITS_WRAP;
  }
  return (uint16_t)(prev + 1u);
}

// Round a byte size up to the next power-of-two shape accepted by Rust's
// `CmpLogMap::values_of` ({1, 2, 4, 8, 16, 32, 64}).
static inline uint8_t cmplog_std_pow2_size(uint8_t size) {
  if (size <= 1) { return 1; }
  if (size <= 2) { return 2; }
  if (size <= 4) { return 4; }
  if (size <= 8) { return 8; }
  if (size <= 16) { return 16; }
  if (size <= 32) { return 32; }
  return 64;
}

// size is the operand size of instruction in bytes, must be > 0.
static inline void cmplog_instructions_checked(uintptr_t k, uint8_t size,
                                               uint64_t arg1, uint64_t arg2,
                                               uint8_t arg1_is_const) {
  if (!libafl_cmplog_enabled || size == 0 || k >= CMPLOG_MAP_W) { return; }
  libafl_cmplog_enabled = false;

  uint8_t  shape = (uint8_t)(cmplog_std_pow2_size(size) - 1u);
  uint16_t hits;
  if (libafl_cmplog_map_ptr->headers[k].kind != CMPLOG_KIND_INS) {
    libafl_cmplog_map_ptr->headers[k].kind = CMPLOG_KIND_INS;
    libafl_cmplog_map_ptr->headers[k].hits = 1;
    libafl_cmplog_map_ptr->headers[k].shape = shape;
    hits = 0;
  } else {
    hits = libafl_cmplog_map_ptr->headers[k].hits;
    libafl_cmplog_map_ptr->headers[k].hits =
        cmplog_next_hits_u16(hits, (uint16_t)CMPLOG_MAP_H);
    if (libafl_cmplog_map_ptr->headers[k].shape < shape) {
      libafl_cmplog_map_ptr->headers[k].shape = shape;
    }
  }

  size_t slot = (size_t)hits % CMPLOG_MAP_H;
  libafl_cmplog_map_ptr->vals.operands[k][slot].v0 = arg1;
  libafl_cmplog_map_ptr->vals.operands[k][slot].v1 = arg2;
  libafl_cmplog_map_ptr->vals.operands[k][slot].v0_is_const = arg1_is_const;
  libafl_cmplog_enabled = true;
}

static inline void cmplog_instructions_checked_extended_parts(
    uintptr_t k, uint8_t size, uint64_t arg1_lo, uint64_t arg1_hi,
    uint64_t arg2_lo, uint64_t arg2_hi, uint8_t attr) {
#ifdef CMPLOG_EXTENDED
  if (!libafl_cmplog_enabled || size == 0 || size > 32 || k >= CMPLOG_MAP_W) {
    return;
  }
  libafl_cmplog_enabled = false;

  uint16_t             shape = (uint16_t)(size - 1u);
  CmpLogHeaderExtended hdr = libafl_cmplog_map_extended_ptr->headers[k];
  uint16_t             hits;
  if (cmplog_ext_hdr_type(hdr) != CMPLOG_KIND_INS) {
    hits = 0;
    hdr = cmplog_ext_hdr_pack(1, shape, CMPLOG_KIND_INS, attr);
  } else {
    hits = cmplog_ext_hdr_hits(hdr);
    uint16_t cur_shape = cmplog_ext_hdr_shape(hdr);
    if (cur_shape < shape) { cur_shape = shape; }
    hdr = cmplog_ext_hdr_pack(cmplog_next_hits_u6(hits), cur_shape,
                              CMPLOG_KIND_INS, attr);
  }
  libafl_cmplog_map_extended_ptr->headers[k] = hdr;

  size_t slot = (size_t)hits % CMPLOG_MAP_H;
  libafl_cmplog_map_extended_ptr->vals.operands[k][slot].v0 = arg1_lo;
  libafl_cmplog_map_extended_ptr->vals.operands[k][slot].v0_128 = arg1_hi;
  libafl_cmplog_map_extended_ptr->vals.operands[k][slot].v1 = arg2_lo;
  libafl_cmplog_map_extended_ptr->vals.operands[k][slot].v1_128 = arg2_hi;
  libafl_cmplog_enabled = true;
#else
  (void)k;
  (void)size;
  (void)arg1_lo;
  (void)arg1_hi;
  (void)arg2_lo;
  (void)arg2_hi;
  (void)attr;
#endif
}

// size is the operand size of instruction in bytes, must be > 0.
static inline void cmplog_instructions_checked_extended(
    uintptr_t k, uint8_t size, uint64_t arg1, uint64_t arg2, uint8_t attr) {
  cmplog_instructions_checked_extended_parts(k, size, arg1, 0, arg2, 0, attr);
}

// cmplog routines with independent validated lengths after area check
static inline void cmplog_routines_checked_pair(uintptr_t      k,
                                                const uint8_t *ptr1,
                                                size_t         len1,
                                                const uint8_t *ptr2,
                                                size_t         len2) {
  if (!libafl_cmplog_enabled || len1 == 0 || len2 == 0 || k >= CMPLOG_MAP_W) {
    return;
  }
  if (len1 > CMPLOG_RTN_LEN) { len1 = CMPLOG_RTN_LEN; }
  if (len2 > CMPLOG_RTN_LEN) { len2 = CMPLOG_RTN_LEN; }
  libafl_cmplog_enabled = false;

  size_t   max_len = len1 > len2 ? len1 : len2;
  uint8_t  shape = (uint8_t)(max_len - 1u);
  uint16_t hits;
  if (libafl_cmplog_map_ptr->headers[k].kind != CMPLOG_KIND_RTN) {
    libafl_cmplog_map_ptr->headers[k].kind = CMPLOG_KIND_RTN;
    libafl_cmplog_map_ptr->headers[k].hits = 1;
    libafl_cmplog_map_ptr->headers[k].shape = shape;
    hits = 0;
  } else {
    hits = libafl_cmplog_map_ptr->headers[k].hits;
    libafl_cmplog_map_ptr->headers[k].hits =
        cmplog_next_hits_u16(hits, (uint16_t)CMPLOG_MAP_RTN_H);
    if (libafl_cmplog_map_ptr->headers[k].shape < shape) {
      libafl_cmplog_map_ptr->headers[k].shape = shape;
    }
  }

  // CMPLOG_MAP_RTN_H may not be a power of two (e.g. 11 on 64-bit), so use %.
  size_t         slot = (size_t)hits % CMPLOG_MAP_RTN_H;
  CmpLogRoutine *entry = &libafl_cmplog_map_ptr->vals.routines[k][slot];
  MEMCPY(entry->v0, ptr1, len1);
  if (len1 < CMPLOG_RTN_LEN) {
    MEMSET(entry->v0 + len1, 0, CMPLOG_RTN_LEN - len1);
  }
  MEMCPY(entry->v1, ptr2, len2);
  if (len2 < CMPLOG_RTN_LEN) {
    MEMSET(entry->v1 + len2, 0, CMPLOG_RTN_LEN - len2);
  }
  entry->v0_len = (uint8_t)len1;
  entry->v1_len = (uint8_t)len2;
  libafl_cmplog_enabled = true;
}

static inline void cmplog_routines_checked(uintptr_t k, const uint8_t *ptr1,
                                           const uint8_t *ptr2, size_t len) {
  cmplog_routines_checked_pair(k, ptr1, len, ptr2, len);
}

// cmplog routines with independent validated lengths after area check
static inline void cmplog_routines_checked_extended_pair(
    uintptr_t k, const uint8_t *ptr1, size_t len1, const uint8_t *ptr2,
    size_t len2, uint8_t is_string) {
#ifdef CMPLOG_EXTENDED
  if (!libafl_cmplog_enabled || len1 == 0 || len2 == 0 || k >= CMPLOG_MAP_W) {
    return;
  }
  if (len1 > CMPLOG_RTN_LEN) { len1 = CMPLOG_RTN_LEN; }
  if (len2 > CMPLOG_RTN_LEN) { len2 = CMPLOG_RTN_LEN; }
  libafl_cmplog_enabled = false;

  size_t               max_len = len1 > len2 ? len1 : len2;
  uint16_t             shape = (uint16_t)(max_len - 1u);
  CmpLogHeaderExtended hdr = libafl_cmplog_map_extended_ptr->headers[k];
  uint16_t             hits;
  if (cmplog_ext_hdr_type(hdr) != CMPLOG_KIND_RTN) {
    hits = 0;
    hdr = cmplog_ext_hdr_pack(1, shape, CMPLOG_KIND_RTN, 0);
  } else {
    hits = cmplog_ext_hdr_hits(hdr);
    uint16_t cur_shape = cmplog_ext_hdr_shape(hdr);
    if (cur_shape < shape) { cur_shape = shape; }
    hdr = cmplog_ext_hdr_pack(cmplog_next_hits_u6(hits), cur_shape,
                              CMPLOG_KIND_RTN, cmplog_ext_hdr_attr(hdr));
  }
  libafl_cmplog_map_extended_ptr->headers[k] = hdr;

  size_t                 slot = (size_t)hits % CMPLOG_MAP_RTN_EXTENDED_H;
  uint8_t                flag = is_string ? (uint8_t)0x80u : (uint8_t)0u;
  CmpLogRoutineExtended *entry =
      &libafl_cmplog_map_extended_ptr->vals.routines[k][slot];
  MEMSET(entry, 0, sizeof(*entry));
  entry->v0_len = (uint8_t)(flag + (uint8_t)len1);
  entry->v1_len = (uint8_t)(flag + (uint8_t)len2);
  MEMCPY(entry->v0, ptr1, len1);
  MEMCPY(entry->v1, ptr2, len2);
  libafl_cmplog_enabled = true;
#else
  (void)k;
  (void)ptr1;
  (void)len1;
  (void)ptr2;
  (void)len2;
  (void)is_string;
#endif
}

// Expose these APIs so that you can still call into them from outside
// libafl_targets.
void __libafl_targets_cmplog_instructions(uintptr_t k, uint8_t shape,
                                          uint64_t arg1, uint64_t arg2);
void __libafl_targets_cmplog_instructions_extended(uintptr_t k, uint8_t shape,
                                                   uint64_t arg1,
                                                   uint64_t arg2);
void __libafl_targets_cmplog_routines(uintptr_t k, const uint8_t *ptr1,
                                      const uint8_t *ptr2);
void __libafl_targets_cmplog_routines_len(uintptr_t k, const uint8_t *ptr1,
                                          const uint8_t *ptr2, size_t len);
void __libafl_targets_cmplog_routines_strn(uintptr_t k, const uint8_t *ptr1,
                                           const uint8_t *ptr2, size_t len);

#endif
