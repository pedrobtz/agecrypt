/*
 * Package-owned build configuration for the vendored mlkem-native
 * (src/mlkem/), replacing upstream's mlkem/mlkem_native_config.h. Upstream
 * documents every option in that file; only those agecrypt sets are here.
 *
 * mlkem-native includes this file through MLK_CONFIG_FILE, which
 * src/mlkem768.c and src/mlkem.h define as a path relative to
 * src/mlkem/src/common.h. Include src/mlkem.h, not this file, elsewhere.
 */
#ifndef AGECRYPT_MLKEM_CONFIG_H
#define AGECRYPT_MLKEM_CONFIG_H

/* ML-KEM-768 only: the parameter set of age's mlkem768x25519 recipients. */
#define MLK_CONFIG_PARAMETER_SET 768

/*
 * Every global symbol starts with agecrypt_mlkem768_, so nothing collides
 * with another copy of mlkem-native loaded into the same R process.
 */
#define MLK_CONFIG_NAMESPACE_PREFIX agecrypt_mlkem768

/*
 * MLK_CONFIG_USE_NATIVE_BACKEND_ARITH and _FIPS202 stay undefined: the
 * portable C code only, which is all that is vendored. MLK_CONFIG_NO_ASM
 * stays undefined too, so that the one-line inline-assembly barriers remain
 * under gcc and clang: the value barrier that keeps the compiler from
 * turning constant-time selections into branches, and the one that keeps
 * zeroization from being optimised away. Without them upstream refuses to
 * build (no plausibly secure zeroization) unless a replacement is supplied.
 */

/*
 * Randomness comes from the operating system through the package's own
 * randombuf() (src/platform.c), as for the rest of the package. mlkem-native
 * expects 0 on success; randombuf() returns nonzero on success.
 */
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__) && defined(MLK_BUILD_INTERNAL)
#include <stddef.h>
#include <stdint.h>
int randombuf(unsigned char *buf, int len);
static int
mlk_randombytes(uint8_t *out, size_t outlen)
{
	if(outlen > 1024)
		return -1;
	return randombuf(out, (int)outlen) ? 0 : -1;
}
#endif

#endif
