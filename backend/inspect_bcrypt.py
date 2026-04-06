import bcrypt
print('bcrypt module:', bcrypt)
print('attrs:', [a for a in dir(bcrypt) if not a.startswith('_')])
print('has __about__:', hasattr(bcrypt, '__about__'))
print('version attrs:', getattr(bcrypt, '__version__', None), getattr(bcrypt, '__version__', None))
try:
    print('test hashpw on short pw:')
    h = bcrypt.hashpw(b'password', bcrypt.gensalt())
    print('ok hash len', len(h))
except Exception as e:
    import traceback
    traceback.print_exc()
