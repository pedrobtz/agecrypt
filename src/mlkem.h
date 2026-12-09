/*
 * The vendored mlkem-native API (src/mlkem/mlkem_native.h) as agecrypt
 * builds it: ML-KEM-768, every symbol prefixed agecrypt_mlkem768_. Include
 * this header, never src/mlkem/mlkem_native.h directly, so the configuration
 * matches the one src/mlkem768.c compiled. The quoted name is found through
 * `-iquote .` in src/Makevars and src/Makevars.win.
 */
#ifndef AGECRYPT_MLKEM_H
#define AGECRYPT_MLKEM_H

#define MLK_CONFIG_FILE "mlkem_config.h"
#include "mlkem/mlkem_native.h"

/*
 * The "accumulated" ML-KEM-768 test of Go's crypto/mlkem (TestAccumulated,
 * final FIPS 203): n key generations, encapsulations and decapsulations
 * whose inputs are read from SHAKE-128 of the empty input and whose outputs
 * are absorbed into a running SHAKE-128; its first 32 bytes go to out.
 * Returns 0, or -1 if an ML-KEM call failed or a decapsulation disagreed
 * with its encapsulation. For tests only (src/mlkem768.c).
 */
int agecrypt_mlkem768_accumulated(int n, uint8_t out[32]);

#endif
