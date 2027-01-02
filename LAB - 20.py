roles = {
    "admin":  {"read", "write", "delete", "manage_users"},
    "editor": {"read", "write"},
    "viewer": {"read"},
}
user_roles = {
    "asha":  ["admin"],
    "ravi":  ["editor"],
    "meena": ["viewer"],
    "kumar": ["viewer", "editor"],
}

def has_permission(user, action):
    allowed = set()
    for r in user_roles.get(user, []):
        allowed |= roles[r]
    return action in allowed

tests = [("asha", "manage_users"), ("ravi", "write"), ("ravi", "delete"),
         ("meena", "write"), ("kumar", "write"), ("guest", "read")]
for user, action in tests:
    print(f"{user:<6} -> {action:<13}", "ALLOWED" if has_permission(user, action) else "DENIED")
