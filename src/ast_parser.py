"""Safe static parsing and iterative AST helpers. Never executes source code."""
import ast
from pathlib import Path

DEFAULT_MAX_BYTES = 2_000_000

def decode_bytes(raw: bytes):
    """Decode UTF-8 (with BOM) or latin-1; remove NULs and report anomalies."""
    anomaly = b"\x00" in raw
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text, anomaly = raw.decode("latin-1"), True
    if "\x00" in text:
        text = text.replace("\x00", "")
    return text, anomaly

def read_source(path, max_bytes=DEFAULT_MAX_BYTES):
    raw = Path(path).read_bytes()
    if len(raw) > max_bytes:
        return None, "SKIPPED_TOO_LARGE", f"File is {len(raw)} bytes; limit is {max_bytes}"
    text, anomaly = decode_bytes(raw)
    return (text, anomaly), "OK", ""

def parse_source(source: str):
    """Parse only. SyntaxError/ValueError/RecursionError are left to caller."""
    return ast.parse(source)

def walk(root):
    """Iterative preorder traversal returning (node,depth) and parent pointers."""
    stack = [(root, None, 0)]; ordered = []; parents = {}
    while stack:
        node, parent, depth = stack.pop()
        ordered.append((node, depth))
        if parent is not None: parents[node] = parent
        children = list(ast.iter_child_nodes(node))
        for child in reversed(children): stack.append((child, node, depth + 1))
    return ordered, parents

def aliases(tree):
    """Build module/global import aliases, including dotted module aliases."""
    result = {}
    ordered, _ = walk(tree)
    for node, _depth in ordered:
        if isinstance(node, ast.Import):
            for item in node.names:
                result[item.asname or item.name.split('.')[0]] = item.name if item.asname else item.name.split('.')[0]
        elif isinstance(node, ast.ImportFrom):
            prefix = '.' * node.level + (node.module or '')
            for item in node.names:
                result[item.asname or item.name] = f"{prefix}.{item.name}".strip('.')
    return result

def dotted(node, names=None):
    """Resolve a Name/Attribute expression through the import alias map."""
    names = names or {}
    parts=[]; cur=node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr); cur=cur.value
    if isinstance(cur, ast.Name):
        root=names.get(cur.id,cur.id)
        return '.'.join([root]+list(reversed(parts)))
    return ''

FRIENDLY_NAMES={'Module':'Program','Import':'Import Library','ImportFrom':'Import Library','Assign':'Save Variable','AugAssign':'Save Variable','AnnAssign':'Save Variable','Call':'Run Action','Attribute':'Use Tool / Property','Constant':'Text / Value','FunctionDef':'Function','AsyncFunctionDef':'Function','ClassDef':'Class','Name':'Variable (Hidden)','Return':'Return Value','If':'Condition (If)','For':'Loop','While':'Loop','Expr':'Step','Subscript':'Look Up Value','BinOp':'Combine Values','arguments':'Inputs','arg':'Input','keyword':'Option','List':'Collection','Dict':'Collection','Tuple':'Collection'}
PLAIN_TAGS={'SOURCE':'Reads Secret','SINK':'Sends Data Out','DECODE':'Decodes Text','EXEC':'Runs Hidden Code'}

def skeleton(tree, tags=None, max_depth=8, max_nodes=150):
    """Build a nested AST tree with explicit-stack traversal and hard output caps."""
    tags=tags or {}
    def record(node):
        kind=type(node).__name__
        raw=tags.get(id(node),()); tag=next((PLAIN_TAGS[t] for t in ('SOURCE','SINK','DECODE','EXEC') if t in raw),None)
        return {'type':kind,'label':FRIENDLY_NAMES.get(kind,kind),'line':getattr(node,'lineno',1 if kind=='Module' else None),'tag':tag,'children':[]}
    root=record(tree); stack=[(tree,root,0)]; emitted=1; omitted=0; filtered={'Load','Store','Del','alias'}
    while stack:
        parent,parent_json,depth=stack.pop()
        if depth>=max_depth:
            omitted+=sum(1 for _ in ast.iter_child_nodes(parent)); continue
        children=list(ast.iter_child_nodes(parent)); pending=[]
        for child in children:
            if type(child).__name__ in filtered:
                pending.extend((grand,parent_json,depth) for grand in ast.iter_child_nodes(child)); continue
            if emitted>=max_nodes: omitted+=1; continue
            child_json=record(child); parent_json['children'].append(child_json); emitted+=1
            pending.append((child,child_json,depth+1))
        stack.extend(reversed(pending))
    if omitted and emitted<max_nodes:
        root['children'].append({'type':'Truncated','label':f'… {omitted} more nodes','line':None,'tag':None,'children':[]})
    return root
