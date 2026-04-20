"""
Safe formula evaluator for the custom reports DSL.
Supports: +, -, *, /, SUM(), AVG(), and column references.
Parses into an AST and rejects anything outside the whitelist.
"""
import ast
import operator


ALLOWED_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}

ALLOWED_FUNCS = {
    "SUM": sum,
    "AVG": lambda xs: sum(xs) / len(xs) if xs else 0,
    "MIN": min,
    "MAX": max,
}


def evaluate_formula(formula, context=None):
    context = context or {}
    tree = ast.parse(formula, mode="eval")
    # Validate AST nodes are within the allowed whitelist to prevent abuse.
    _validate_ast(tree)
    return _eval_node(tree.body, context)

def _validate_ast(node):
    allowed = (
        ast.Expression,
        ast.BinOp,
        ast.UnaryOp,
        ast.Constant,
        ast.Name,
        ast.Call,
        ast.Load,
        ast.Add,
        ast.Sub,
        ast.Mult,
        ast.Div,
        ast.USub,
    )
    for n in ast.walk(node):
        if not isinstance(n, allowed):
            raise ValueError(f"unsupported node in formula: {type(n).__name__}")


def _eval_node(node, context):
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError("only numeric constants allowed")

    if isinstance(node, ast.Name):
        if node.id not in context:
            raise ValueError(f"unknown column: {node.id}")
        return context[node.id]

    if isinstance(node, ast.BinOp):
        op_type = type(node.op)
        if op_type not in ALLOWED_BINOPS:
            raise ValueError(f"operator not allowed: {op_type.__name__}")
        return ALLOWED_BINOPS[op_type](
            _eval_node(node.left, context),
            _eval_node(node.right, context),
        )

    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name):
            raise ValueError("only named function calls allowed")
        fname = node.func.id
        if fname not in ALLOWED_FUNCS:
            raise ValueError(f"function not allowed: {fname}")
        args = [_eval_node(a, context) for a in node.args]
        return ALLOWED_FUNCS[fname](*args)

    raise ValueError(f"unsupported expression: {type(node).__name__}")
