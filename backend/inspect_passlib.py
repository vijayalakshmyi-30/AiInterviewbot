from passlib.context import CryptContext
ctx = CryptContext(schemes=["bcrypt_sha256","bcrypt"], deprecated="auto")
for pw in ['a'*100, 'a'*10]:
    try:
        print('\nTrying len', len(pw))
        h = ctx.hash(pw)
        print('hashed ok, prefix:', h[:10])
    except Exception:
        import traceback
        traceback.print_exc()
