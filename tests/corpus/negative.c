/* Things that look like crypto and are not. No line here may produce a finding. */
/* MD5_Init(&c); RSA_new(); */
// SHA1_Init(&c);
enum hash { MD5, SHA1, RC4 };
int MD5_Initialize(void);
int my_RSA_new_wrapper;
int xRSA_new;
const char *doc = "call MD5_Init(&c) then RSA_new()";
const char *quote = "a \" MD5_Init \" b";
char tick = '"';
int after_tick = 1; int MD5_state;
#define STR(x) #x
const char *plain = "MD5";
void not_dispatch(void) {
    printf("%s", "SHA1");
    EVP_MD_fetch;
    void *p = EVP_MD_fetch;
    int md5_len = 16, sha1_len = 20;
}
