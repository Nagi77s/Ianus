/* Documented limits. "known-miss" is real use ianus cannot see; "known-fp" is
 * reported although it is not a use. The runner checks that each one still
 * behaves like this, so the documentation cannot drift from the tool. */
void limits(const char *algo) {
#if 0
    MD5_Init(&c);                                  /* known-fp: MD5_Init (preprocessor is not evaluated) */
#endif
    EVP_MD_fetch(NULL, algo, NULL);                /* known-miss: algorithm chosen by a variable */
    my_sha1_update(&ctx, data, n);                 /* known-miss: own implementation, own name */
    HASH(MD5)(&c);                                 /* known-miss: token pasting */
}
