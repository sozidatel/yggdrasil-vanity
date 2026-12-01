// The clamped Ed25519 scalar fits in 255 bits. Multiplication by the
// prime-order base point implicitly reduces it modulo the group order.
static void point_for_seed(const __global uchar *seed, ge25519 *point) {
  uchar key[32], hash[64];
  for (size_t i = 0; i < 32; i++) key[i] = seed[i];
  sha512_hash(key, hash);
  hash[0] &= 248;
  hash[31] &= 63;
  hash[31] |= 64;

  bignum256modm scalar;
  expand_raw256_modm(scalar, hash);
  ge25519_scalarmult_base_niels(point, scalar);
}

static void write_pubkey(__global uchar *result, const ge25519 *point, const bignum25519 inv_z) {
  uchar pubkey[32];
  ge25519_pack(pubkey, point, inv_z);
  for (size_t i = 0; i < 32; i++) result[i] = pubkey[i];
}

#ifdef YGG_BATCH_INVERSION
#define POINTS_PER_ITEM 4
#else
#define POINTS_PER_ITEM 1
#endif

__kernel void generate_pubkey(__global uchar *results, const __global uchar *keys) {
  size_t const n = get_global_size(0);
  size_t const i = get_global_id(0);
  size_t const groups = n / POINTS_PER_ITEM;
  if (i >= groups) {
    size_t const tail = i - groups;
    if (tail >= n % POINTS_PER_ITEM) return;
    size_t const index = groups * POINTS_PER_ITEM + tail;
    ge25519 point;
    bignum25519 inv_z;
    point_for_seed(keys + index * 32, &point);
    curve25519_recip(inv_z, point.z);
    write_pubkey(results + index * 32, &point, inv_z);
    return;
  }

  // Stride by groups so adjacent GPU lanes read adjacent keys. One inversion
  // of the product yields the inverses of all Z coordinates in this group.
  ge25519 points[POINTS_PER_ITEM];
  bignum25519 products[POINTS_PER_ITEM], inv, inv_z;
  #pragma unroll
  for (int j = 0; j < POINTS_PER_ITEM; j++) {
    point_for_seed(keys + (i + j * groups) * 32, &points[j]);
    if (j == 0) curve25519_copy(products[0], points[0].z);
    else curve25519_mul(products[j], products[j - 1], points[j].z);
  }

  curve25519_recip(inv, products[POINTS_PER_ITEM - 1]);
  #pragma unroll
  for (int j = POINTS_PER_ITEM - 1; j > 0; j--) {
    curve25519_mul(inv_z, inv, products[j - 1]);
    write_pubkey(results + (i + j * groups) * 32, &points[j], inv_z);
    curve25519_mul(inv, inv, points[j].z);
  }
  write_pubkey(results + i * 32, &points[0], inv);
}
