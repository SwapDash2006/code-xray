"""Plain-language model reasons backed by SHAP contributions."""
import numpy as np

TITLES={
 'max_string_entropy':('Scrambled Text','Random-looking text often hides links or payloads'),
 'mean_string_entropy':('Scrambled Text','Random-looking text often hides links or payloads'),
 'high_entropy_string_count':('Encoded Text Blocks','Contains hidden or scrambled string blocks'),
 'max_string_length':('Unusually Long Text','Long text string often used for hidden data or URLs'),
 'inv_source_sink_distance':('Secret Read Near Send','Reads a secret and sends data out closely together'),
 'min_source_sink_distance':('Secret Read Near Send','Reads a secret and sends data out closely together'),
 'has_setup_install_hook':('Auto-Run On Install','Runs hidden actions automatically when installed'),
 'dynamic_exec_count':('Runs Hidden Code','Executes dynamically built code at runtime'),
 'decode_call_count':('Decodes Hidden Data','Unpacks encoded text (like Base64) before running'),
}

def _native(model,row):
    import xgboost as xgb
    matrix=xgb.DMatrix(np.asarray(row,dtype=float).reshape(1,-1))
    return model.get_booster().predict(matrix,pred_contribs=True)[0][:-1]

def _values(model,row):
    matrix=np.asarray(row,dtype=float).reshape(1,-1)
    try:
        import shap
        raw=shap.TreeExplainer(model).shap_values(matrix)
        if isinstance(raw,list):raw=raw[-1]
        arr=np.asarray(raw)
        if arr.ndim==3:arr=arr[-1]
        return arr.reshape(-1),'shap.TreeExplainer'
    except Exception:
        return np.asarray(_native(model,matrix)).reshape(-1),'xgboost.pred_contribs'

def _plain(feature,evidence):
    if feature in TITLES:title,reason=TITLES[feature]
    elif feature.startswith('ngram:'):
        title,reason='Risky Code Structure','Code tree shape closely matches known malware patterns'
    else:title,reason='Code Behavior Signal','This code behavior helped the model assess the script'
    lines=[]
    if feature in ('source_count','sensitive_credential_source_count'):lines=evidence.get('sources',[])
    elif feature in ('sink_count','outbound_post_count','outbound_get_count'):lines=evidence.get('sinks',[])
    elif feature=='dynamic_exec_count':lines=evidence.get('dynamic_exec_calls',[])
    elif feature=='decode_call_count':lines=evidence.get('decode_calls',[])
    elif feature=='has_setup_install_hook':lines=evidence.get('install_hooks',[])
    elif feature=='high_entropy_string_count':lines=[x['line'] for x in evidence.get('high_entropy_strings',[])]
    elif feature in ('inv_source_sink_distance','min_source_sink_distance'):
        pair=evidence.get('closest_source_sink') or {}; lines=[n for n in (pair.get('source_line'),pair.get('sink_line')) if n]
    elif feature.startswith('ngram:'):
        pair=evidence.get('closest_source_sink') or {}; lines=[n for n in (pair.get('source_line'),pair.get('sink_line')) if n]
    if feature in ('inv_source_sink_distance','min_source_sink_distance'):
        pair=evidence.get('closest_source_sink') or {}
        if pair.get('source_line') and pair.get('sink_line'):
            reason=f"Reads a secret on line {pair['source_line']} and sends data out on line {pair['sink_line']}"
    return {'title':title,'detail':reason,'lines':lines}

def explain(model,rows,schema,evidence,top_n=5):
    batch=[]
    for row in rows:
        vals,method=_values(model,row)
        ranked=[(ix,float(value)) for ix,value in sorted(enumerate(vals),key=lambda x:abs(float(x[1])),reverse=True) if float(value)!=0.0][:top_n]
        batch.append([dict(_plain(schema[ix] if ix<len(schema) else 'behavior',evidence),impact=impact,direction='up' if impact>0 else 'down') for ix,impact in ranked])
    return batch
