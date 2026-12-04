/*
 * Builds the vendored mlkem-native (src/mlkem/) as one translation unit,
 * upstream's "monolithic build", configured by src/mlkem_config.h. Nothing
 * under src/mlkem/ is edited; the build options live here and in that file.
 *
 * The monolithic file undefines upstream's internal macro names (mlk_*) at
 * its end, so the test helper below calls the prefixed functions those
 * names stand for (agecrypt_mlkem768_shake128_init, ...), which stay
 * declared.
 */
#define MLK_CONFIG_FILE "mlkem_config.h"
#include "mlkem/mlkem_native.c"

#include "mlkem.h"

/*
 * A SHAKE-128 sponge that absorbs in pieces, built on upstream's Keccak-f
 * permutation. Upstream's mlk_shake128_absorb_once takes one buffer, and the
 * accumulated test absorbs about 23 MB in 40 000 writes.
 */
#define ACC_RATE 168 /* SHAKE-128 rate in bytes */

typedef struct {
	uint64_t s[25]; /* Keccak-f[1600] lanes */
	unsigned pos;
} AccSponge;

static void
acc_init(AccSponge *a)
{
	memset(a, 0, sizeof *a);
}

static void
acc_absorb(AccSponge *a, const uint8_t *in, size_t len)
{
	unsigned take;

	while(len > 0) {
		take = ACC_RATE - a->pos;
		if(take > len)
			take = (unsigned)len;
		agecrypt_mlkem768_keccakf1600_xor_bytes(a->s, in, a->pos, take);
		a->pos += take;
		in += take;
		len -= take;
		if(a->pos == ACC_RATE) {
			agecrypt_mlkem768_keccakf1600_permute(a->s);
			a->pos = 0;
		}
	}
}

/* Pads and squeezes the first 32 bytes; the sponge is spent afterwards. */
static void
acc_final(AccSponge *a, uint8_t out[32])
{
	static const uint8_t ds = 0x1f, last = 0x80;

	agecrypt_mlkem768_keccakf1600_xor_bytes(a->s, &ds, a->pos, 1);
	agecrypt_mlkem768_keccakf1600_xor_bytes(a->s, &last, ACC_RATE - 1, 1);
	agecrypt_mlkem768_keccakf1600_permute(a->s);
	agecrypt_mlkem768_keccakf1600_extract_bytes(a->s, out, 0, 32);
}

/* The deterministic RNG: SHAKE-128 of the empty input, read in order. */
typedef struct {
	mlk_shake128ctx ctx;
	uint8_t block[ACC_RATE];
	unsigned pos;
} AccRng;

static void
rng_init(AccRng *r)
{
	static const uint8_t none[1] = {0};

	agecrypt_mlkem768_shake128_init(&r->ctx);
	agecrypt_mlkem768_shake128_absorb_once(&r->ctx, none, 0);
	r->pos = ACC_RATE;
}

static void
rng_read(AccRng *r, uint8_t *out, size_t len)
{
	while(len > 0) {
		if(r->pos == ACC_RATE) {
			agecrypt_mlkem768_shake128_squeezeblocks(r->block, 1, &r->ctx);
			r->pos = 0;
		}
		*out++ = r->block[r->pos++];
		len--;
	}
}

/*
 * See src/mlkem.h. The order of reads and writes is Go's TestAccumulated
 * (src/crypto/mlkem/mlkem_test.go), so the hashes it publishes for 100 and
 * 10 000 iterations are the oracle. C2SP CCTV's accumulated hashes are not:
 * they follow the FIPS 203 draft, whose key generation differs.
 */
int
agecrypt_mlkem768_accumulated(int n, uint8_t out[32])
{
	uint8_t ek[MLKEM768_PUBLICKEYBYTES], dk[MLKEM768_SECRETKEYBYTES];
	uint8_t ct[MLKEM768_CIPHERTEXTBYTES], badct[MLKEM768_CIPHERTEXTBYTES];
	uint8_t seed[2 * MLKEM_SYMBYTES], m[MLKEM_SYMBYTES];
	uint8_t k[MLKEM_BYTES], k2[MLKEM_BYTES];
	AccRng rng;
	AccSponge acc;
	int i;

	rng_init(&rng);
	acc_init(&acc);
	for(i = 0; i < n; i++) {
		rng_read(&rng, seed, sizeof seed); /* d || z */
		if(agecrypt_mlkem768_keypair_derand(ek, dk, seed) != 0)
			goto fail;
		acc_absorb(&acc, ek, sizeof ek);
		rng_read(&rng, m, sizeof m);
		if(agecrypt_mlkem768_enc_derand(ct, k, ek, m) != 0)
			goto fail;
		acc_absorb(&acc, ct, sizeof ct);
		acc_absorb(&acc, k, sizeof k);
		if(agecrypt_mlkem768_dec(k2, ct, dk) != 0 ||
		   memcmp(k, k2, sizeof k) != 0)
			goto fail;
		rng_read(&rng, badct, sizeof badct);
		if(agecrypt_mlkem768_dec(k2, badct, dk) != 0)
			goto fail;
		acc_absorb(&acc, k2, sizeof k2);
	}
	acc_final(&acc, out);
	agecrypt_mlkem768_shake128_release(&rng.ctx);
	return 0;
fail:
	agecrypt_mlkem768_shake128_release(&rng.ctx);
	return -1;
}
