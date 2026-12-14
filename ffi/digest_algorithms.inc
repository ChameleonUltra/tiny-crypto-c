/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Digest IDs and sizes are shared. Each consumer selects its public operation. */
#if DIGEST_ENABLED(MD5)
DIGEST_ENTRY(MD5)
#endif
#if DIGEST_ENABLED(SHA1)
DIGEST_ENTRY(SHA1)
#endif
#if DIGEST_ENABLED(SHA224)
DIGEST_ENTRY(SHA224)
#endif
#if DIGEST_ENABLED(SHA256)
DIGEST_ENTRY(SHA256)
#endif
#if DIGEST_ENABLED(SHA384)
DIGEST_ENTRY(SHA384)
#endif
#if DIGEST_ENABLED(SHA512)
DIGEST_ENTRY(SHA512)
#endif
