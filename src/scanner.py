"""Model-backed static scanner; candidate code is parsed only, never run."""
import ast, base64, hashlib, re
import builtins
from pathlib import Path
from .ast_parser import read_source, parse_source, skeleton
from .feature_extractor import extract

ROOT=Path(__file__).resolve().parents[1]; MODEL_DIR=ROOT/'models'
class ModelMissing(RuntimeError): pass

def naive_regex_scan(code):
    return {'flagged':bool(re.search(r'(os\.environ|os\.getenv|requests\.(post|get|put)|urllib\.request|exec\s*\(|eval\s*\()',code,re.I)),'matches':re.findall(r'(?:os\.environ|os\.getenv|requests\.(?:post|get|put)|urllib\.request|exec\s*\(|eval\s*\()',code,re.I)}

def _model():
    try:
        import joblib
        model=joblib.load(MODEL_DIR/'model.joblib'); vectorizer=joblib.load(MODEL_DIR/'vectorizer.joblib')
        import json
        schema=json.loads((MODEL_DIR/'schema.json').read_text(encoding='utf-8'))
        return model,vectorizer,schema
    except (OSError,ValueError,ImportError,EOFError) as e: raise ModelMissing('Model artifacts missing or unreadable. Run .\\.venv\\Scripts\\python.exe src/train.py') from e

def _row(features,ngrams,schema,vectorizer):
    vocab=vectorizer.transform([' '.join(ngrams['bigrams']+ngrams['trigrams'])]).toarray()[0]
    tokens=vectorizer.get_feature_names_out()
    all_values={**features,**{f'ngram:{token}':float(v) for token,v in zip(tokens,vocab)}}
    return [all_values.get(k,0.0) for k in schema]

def scan_text(code,filename='<memory>',model_bundle=None,max_bytes=2_000_000):
    if len(code.encode('utf-8','replace'))>max_bytes:return {'status':'SKIPPED_TOO_LARGE','risk':0,'level':'LOW','message':'File exceeds configured size limit'}
    anomaly='\x00' in code
    if anomaly: code=code.replace('\x00','')
    try: tree=parse_source(code)
    except (SyntaxError,ValueError,RecursionError) as e:return {'status':'PARSE_ERROR','risk':0,'level':'LOW','message':str(e),'features':{}}
    if not tree.body:return {'status':'EMPTY_OR_NO_AST_NODES','risk':0,'level':'LOW','message':'No executable syntax nodes','features':{},'ast_tree':skeleton(tree,{}),'source_sink_distance':None,'reasons':[],'basic_keyword_scanner':naive_regex_scan(code),'evidence':{'sources':[],'sinks':[],'closest_source_sink':None,'high_entropy_strings':[],'decode_calls':[],'dynamic_exec_calls':[],'install_hooks':[]}}
    features,ngrams,evidence,tags=extract(tree,code,filename)
    features['has_null_bytes_or_encoding_anomaly']=int(anomaly)
    model,vectorizer,schema=model_bundle or _model(); row=_row(features,ngrams,schema,vectorizer)
    probability=float(model.predict_proba([row])[0][1]); pct=round(probability*100,2)
    result={'status':'OK','risk':pct,'probability':probability,'level':'HIGH' if pct>=70 else 'MEDIUM' if pct>=35 else 'LOW','features':features,'evidence':evidence,'ast_tree':skeleton(tree,tags),'source_sink_distance':features['min_source_sink_distance'] if features['min_source_sink_distance']>=0 else None,'basic_keyword_scanner':naive_regex_scan(code)}
    try:
        from .explainer import explain
        result['reasons']=explain(model,[row],schema,evidence)[0]
    except Exception: result['reasons']=[]
    return result

def scan_file(path,max_bytes=2_000_000,model_bundle=None):
    data,status,message=read_source(path,max_bytes)
    if status!='OK':return {'status':status,'risk':0,'level':'LOW','message':message}
    code,anomaly=data; out=scan_text(code,str(path),model_bundle,max_bytes); out['encoding_anomaly']=anomaly
    if anomaly:out.setdefault('warnings',[]).append('Encoding fallback or null byte cleanup was required')
    return out

def scan_path(path,max_bytes=2_000_000,model_bundle=None):
    p=Path(path).resolve()
    if p.is_file():return {str(p):scan_file(p,max_bytes,model_bundle)}
    results={}
    for f in sorted(p.rglob('*.py')):
        try:
            if f.is_symlink() or not f.resolve().is_relative_to(p):continue
            results[str(f.relative_to(p))]=scan_file(f,max_bytes,model_bundle)
        except OSError as e:results[str(f.relative_to(p))]={'status':'READ_ERROR','message':str(e),'risk':0,'level':'LOW'}
    return results

def obfuscate_python_code(code):
    """Deterministically alias imports and rename local identifiers for the demo."""
    try: tree=ast.parse(code)
    except (SyntaxError,ValueError,RecursionError):return code
    imported={}; module_roots={}; import_nodes=[]
    for n in ast.walk(tree):
        if isinstance(n,ast.Import):
            for a in n.names:
                root=a.name.split('.')[0]
                alias=f'_m{len(module_roots)}' if root not in module_roots else module_roots[root]
                module_roots[root]=alias; imported[a.asname or root]=alias
                import_nodes.append((a,alias,True))
        elif isinstance(n,ast.ImportFrom):
            for a in n.names:
                local=a.asname or a.name; alias=f'_m{len(module_roots)}'
                imported[local]=alias; import_nodes.append((a,alias,False))
    names=set(imported)
    for n in ast.walk(tree):
        if isinstance(n,ast.Name) and n.id not in imported and n.id not in module_roots:names.add(n.id)
        elif isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) and n.name not in ('setup','main'):names.add(n.name)
        elif isinstance(n,ast.arg):names.add(n.arg)
    builtin_names=set(dir(builtins))
    local={name:f'_0x{hashlib.sha1(name.encode()).hexdigest()[:6]}' for name in sorted(names) if name not in ('self','cls') and name not in builtin_names}
    function_params={n.name:{a.arg:local.get(a.arg,a.arg) for a in n.args.posonlyargs+n.args.args+n.args.kwonlyargs} for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}
    class Rename(ast.NodeTransformer):
        def visit_Import(self,node):
            for a in node.names:
                root=a.name.split('.')[0]; alias=module_roots[root]
                a.asname=alias
            return node
        def visit_ImportFrom(self,node):
            for a in node.names:a.asname=imported.get(a.asname or a.name,a.asname)
            return node
        def visit_Name(self,node):
            node.id=imported.get(node.id,module_roots.get(node.id,local.get(node.id,node.id))); return node
        def visit_arg(self,node):
            node.arg=local.get(node.arg,node.arg); return node
        def visit_FunctionDef(self,node):
            node.name=local.get(node.name,node.name); self.generic_visit(node); return node
        visit_AsyncFunctionDef=visit_FunctionDef
        def visit_ClassDef(self,node):
            node.name=local.get(node.name,node.name); self.generic_visit(node); return node
        def visit_Call(self,node):
            target=node.func.id if isinstance(node.func,ast.Name) else None
            params=function_params.get(target,{})
            for kw in node.keywords:
                if kw.arg in params:kw.arg=params[kw.arg]
            self.generic_visit(node); return node
        def visit_ExceptHandler(self,node):
            if node.name:node.name=local.get(node.name,node.name)
            self.generic_visit(node); return node
        def visit_Global(self,node):node.names=[local.get(x,x) for x in node.names]; return node
        def visit_Nonlocal(self,node):node.names=[local.get(x,x) for x in node.names]; return node
    try:
        transformed=Rename().visit(tree); ast.fix_missing_locations(transformed); return ast.unparse(transformed)
    except (ValueError,TypeError):return code
