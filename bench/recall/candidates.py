# Independent candidate finder: tokenizes C with its own tiny lexer (comments and
# strings removed), splits identifiers into words, keeps those with an algorithm word.
import os,re,sys,json,collections
KW={'md2','md4','md5','sha1','sha','des','3des','des3','rc2','rc4','rc5','arcfour','blowfish','bf','cast5','idea','rsa','dsa','dh','dhm','ecdh','ecdsa','ecc','x25519','x448','ed25519','ed448','curve25519','ec','ecp','sntrup761','dss','pkcs1','oaep','kex','diffie','hellman','elgamal','secp256r1','secp384r1','prime256v1','ffdh','crc'}
KW-={'crc','sha','ec','bf'}   # too ambiguous alone
root=sys.argv[1]
word=re.compile(r'[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+[a-z]*|[A-Z]+')
def strip(src):
    out=[];i=0;n=len(src);line=1
    res=[]  # (ident,line)
    while i<n:
        c=src[i]
        if c=='\n': line+=1;i+=1;continue
        if src.startswith('//',i):
            while i<n and src[i]!='\n': i+=1
            continue
        if src.startswith('/*',i):
            j=src.find('*/',i+2); j=n if j<0 else j+2
            line+=src.count('\n',i,j); i=j; continue
        if c in '"\'':
            q=c;i+=1
            while i<n and src[i]!=q:
                if src[i]=='\\': i+=1
                if i<n and src[i]=='\n': line+=1
                i+=1
            i+=1; continue
        if c.isalpha() or c=='_':
            j=i
            while j<n and (src[j].isalnum() or src[j]=='_'): j+=1
            res.append((src[i:j],line)); i=j; continue
        i+=1
    return res
def parts(ident):
    ps=[]
    for seg in ident.split('_'):
        ps+= [w.lower() for w in re.findall(r'[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+\d*|[A-Z]+\d*|\d+[a-z]*',seg)]
    return ps
cands=[]
for dp,dn,fn in os.walk(root):
    dn[:]=[d for d in dn if d not in('.git',)]
    for f in fn:
        if not f.endswith(('.c','.h','.cc','.cpp')): continue
        p=os.path.join(dp,f)
        try: src=open(p,errors='replace').read()
        except: continue
        for ident,line in strip(src):
            ps=parts(ident)
            # join sha+1 -> sha1 etc.
            j=''.join(ps)
            hit=[w for w in ps if w in KW] or ([ 'sha1'] if re.search(r'(?i)sha_?1(?!\d)',ident) else [])
            if hit: cands.append((p,line,ident))
json.dump(cands,open('cands.json','w'))
print(len(cands),len(set(c[2] for c in cands)))
