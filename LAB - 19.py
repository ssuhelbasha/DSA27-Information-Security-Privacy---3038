import hmac, hashlib, struct
def hotp(secret, counter, digits=6):
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return str(code).zfill(digits)
def totp(secret, now, step=30):
    return hotp(secret, int(now // step))
def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 100_000).hex()
SECRET = b"12345678901234567890"
users = {"alice": {"salt": b"s@lt", "pw": hash_pw("S3cure#Pass", b"s@lt"), "secret": SECRET}}
def login(user, password, otp, now):
    u = users.get(user)
    if not u or not hmac.compare_digest(hash_pw(password, u["salt"]), u["pw"]):
        return "DENIED: wrong username or password"
    if not hmac.compare_digest(totp(u["secret"], now), otp):
        return "DENIED: invalid one-time code"
    return "ACCESS GRANTED (2 factors verified)"
NOW = 59                               
print("RFC 6238 check (T=59):", hotp(SECRET, 59 // 30, 8), "(expected 94287082)")
code = totp(SECRET, NOW)
print("Current OTP          :", code)
print(login("alice", "S3cure#Pass", code, NOW))
print(login("alice", "S3cure#Pass", "000000", NOW))
print(login("alice", "guess", code, NOW))
