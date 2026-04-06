from app.core import security

long_pw = 'a' * 100
short_pw = 'a' * 10

print('long_pw_bytes:', len(long_pw.encode('utf-8')))
try:
    security.hash_password(long_pw)
    print('long: hashed ok')
except Exception as e:
    print('long: exception:', type(e).__name__, str(e))

try:
    h = security.hash_password(short_pw)
    print('short: hashed ok, len hash=', len(h))
    ok = security.verify_password(short_pw, h)
    print('short: verify ->', ok)
except Exception as e:
    print('short: exception:', type(e).__name__, str(e))
