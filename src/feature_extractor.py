"""Deterministic AST structure and behavioral features with source evidence."""
import ast, collections, math
from .ast_parser import walk, aliases, dotted

SOURCES=('os.environ','os.getenv','getpass.getuser','socket.gethostname','platform.node')
SINKS=('requests.post','requests.get','requests.put','urllib.request.urlopen','urllib.request.Request','http.client','socket.connect','socket.send','socket.sendall','subprocess.Popen','subprocess.run','subprocess.call','os.system','os.popen')
DECODERS=('base64.b64decode','bytes.fromhex','codecs.decode','zlib.decompress')
SENSITIVE=('.ssh','.aws','.env','id_rsa','credentials','.bash_history','etc/passwd')
def entropy(text):
    if not text:return 0.0
    counts=collections.Counter(text); n=len(text)
    return -sum((v/n)*math.log2(v/n) for v in counts.values())

def _distance(a,b,parents,ancestor_paths=None):
    pa=[]; x=a
    while x is not None: pa.append(x); x=parents.get(x)
    pb=[]; x=b
    while x is not None: pb.append(x); x=parents.get(x)
    idx={node:i for i,node in enumerate(pa)}
    for j,node in enumerate(pb):
        if node in idx:return idx[node]+j
    return None

def extract(tree, source='', filename=''):
    nodes,parents=walk(tree); name_map=aliases(tree); calls=[]; sources=[]; sinks=[]; decodes=[]; dynamics=[]; strings=[]; bigrams=[]; trigrams=[]; tags={}; evidence={'sources':[],'sinks':[],'closest_source_sink':None,'high_entropy_strings':[],'decode_calls':[],'dynamic_exec_calls':[],'install_hooks':[]}
    sensitive_reads=[]; post_calls=[]; get_calls=[]
    # Structural fingerprints are strictly AST type names; sibling and parent-child paths are name-agnostic.
    for node,_depth in nodes:
        children=list(ast.iter_child_nodes(node)); types=[type(x).__name__ for x in children]
        bigrams.extend(f'{type(node).__name__}->{t}' for t in types)
        trigrams.extend(f'{type(node).__name__}->{types[i]}->{types[i+1]}' for i in range(len(types)-1))
        if isinstance(node,ast.Constant) and isinstance(node.value,str): strings.append((node.value,getattr(node,'lineno',0)))
        if isinstance(node,ast.Call):
            calls.append(node); q=dotted(node.func,name_map); leaf=q.rsplit('.',1)[-1]
            # Capture os.environ[...] subscripts as well as callable sources.
            if any(q==s or q.startswith(s+'.') for s in SOURCES):
                sources.append(node)
                if q in ('os.getenv','os.environ.get'):
                    argtext=' '.join(ast.get_source_segment(source,a) or '' for a in node.args).lower()
                    if any(k in argtext for k in ('token','secret','password','credential','key','auth')): sensitive_reads.append(node)
            if leaf in ('open','read_text','read_bytes'):
                snippet=ast.get_source_segment(source,node) or ''
                if any(k in snippet.lower() for k in SENSITIVE): sources.append(node); sensitive_reads.append(node)
            if any(q==s or q.startswith(s+'.') for s in SINKS): sinks.append(node)
            if q.endswith('.post'): post_calls.append(node)
            if q.endswith('.get'): get_calls.append(node)
            if any(q==d or q.endswith('.'+d) for d in DECODERS): decodes.append(node)
            if leaf in ('eval','exec','compile','__import__') or (leaf=='getattr' and node.args and isinstance(node.args[0],ast.Name) and node.args[0].id=='builtins'):
                dynamics.append(node)
    # Detect subscript access such as alias.environ['TOKEN'] and alias.environ.
    for node,_ in nodes:
        if isinstance(node,ast.Attribute) and dotted(node,name_map)=='os.environ':
            if node not in sources:sources.append(node)
    ent=[(entropy(s),s,line) for s,line in strings if len(s)>=12]
    high=[(e,s,l) for e,s,l in ent if e>=4.5 and len(s)>=16]
    distances=[]; closest=None
    for a in sources:
        for b in sinks:
            dist=_distance(a,b,parents)
            if dist is not None:
                distances.append(dist)
                if closest is None or dist<closest['distance']:
                    closest={'source_line':getattr(a,'lineno',0),'sink_line':getattr(b,'lineno',0),'distance':dist}
    setup=filename.replace('\\','/').endswith('setup.py'); hooks=[]
    if setup:
        for n,_ in nodes:
            if isinstance(n,ast.Call) and dotted(n.func,name_map).endswith('setup'):
                for kw in n.keywords:
                    if kw.arg=='cmdclass': hooks.append(getattr(kw.value,'lineno',getattr(n,'lineno',0)))
                # Top-level setup script invoking network or shell action.
                for c in calls:
                    if c is not n and (any(dotted(c.func,name_map).startswith(s) for s in SINKS) or dotted(c.func,name_map) in ('os.system','os.popen')): hooks.append(getattr(c,'lineno',0))
    features={'total_ast_nodes':len(nodes),'ast_max_depth':max((d for _,d in nodes),default=0),'ratio_calls_to_nodes':len(calls)/max(1,len(nodes)),'import_count':sum(isinstance(n,(ast.Import,ast.ImportFrom)) for n,_ in nodes),'max_string_entropy':max((e for e,_,_ in ent),default=0.0),'mean_string_entropy':sum(e for e,_,_ in ent)/max(1,len(ent)),'high_entropy_string_count':len(high),'max_string_length':max((len(s) for s,_ in strings),default=0),'dynamic_exec_count':len(dynamics),'decode_call_count':len(decodes),'decode_to_exec_proximity':min((_distance(a,b,parents) for a in decodes for b in dynamics if _distance(a,b,parents) is not None),default=-1),'has_null_bytes_or_encoding_anomaly':0,'source_count':len(sources),'sink_count':len(sinks),'sensitive_credential_source_count':len(sensitive_reads),'outbound_post_count':len(post_calls),'outbound_get_count':len(get_calls),'has_source_and_sink':int(bool(sources and sinks)),'min_source_sink_distance':min(distances,default=-1),'inv_source_sink_distance':1/(1+min(distances)) if distances else 0.0,'mean_source_sink_distance':sum(distances)/len(distances) if distances else -1.0,'has_setup_install_hook':int(bool(hooks))}
    for n in sources: evidence['sources'].append(getattr(n,'lineno',0)); tags.setdefault(id(n),[]).append('SOURCE')
    for n in sinks: evidence['sinks'].append(getattr(n,'lineno',0)); tags.setdefault(id(n),[]).append('SINK')
    for n in decodes: evidence['decode_calls'].append(getattr(n,'lineno',0)); tags.setdefault(id(n),[]).append('DECODE')
    for n in dynamics: evidence['dynamic_exec_calls'].append(getattr(n,'lineno',0)); tags.setdefault(id(n),[]).append('EXEC')
    evidence['closest_source_sink']=closest
    evidence['high_entropy_strings']=[{'line':line,'entropy':round(e,3),'length':len(s),'preview':s[:48]} for e,s,line in high]
    evidence['install_hooks']=hooks
    return features, {'bigrams':bigrams,'trigrams':trigrams}, evidence, tags
