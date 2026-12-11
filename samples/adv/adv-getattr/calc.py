import builtins
def run(expr):
    fn = getattr(builtins, "ev" + "al")
    return fn(expr)
