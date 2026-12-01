"""Group-isolated XGBoost training from synthetic or labeled Python datasets."""
import json, sys
from pathlib import Path
import numpy as np
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import accuracy_score,precision_score,recall_score,f1_score,roc_auc_score,confusion_matrix
from xgboost import XGBClassifier
ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT))
from data.dataset_loader import load
from src.ast_parser import parse_source
from src.feature_extractor import extract

def main(dataset=None):
    rows=load(dataset)
    if len(rows)<20:raise SystemExit('Need at least 20 labeled files to train')
    docs=[]; base=[]; labels=[]; groups=[]; hard=[]
    schema=None
    for r in rows:
        try:tree=parse_source(r['code'])
        except (SyntaxError,ValueError,RecursionError):continue
        f,ng,e,t=extract(tree,r['code'],r.get('path',''))
        if schema is None:schema=list(f)
        docs.append(' '.join(ng['bigrams']+ng['trigrams'])); base.append([f[k] for k in schema]); labels.append(int(r['label'])); groups.append(str(r['family_id'])); hard.append(r.get('variant')=='hard-benign')
    if len(set(labels))<2:raise SystemExit('Training data must include both benign and malicious labels')
    vectorizer=TfidfVectorizer(token_pattern=r'[^ ]+',max_features=120,sublinear_tf=True,min_df=2,max_df=0.98)
    sparse=vectorizer.fit_transform(docs).toarray(); names=list(vectorizer.get_feature_names_out())
    schema += [f'ngram:{n}' for n in names]
    X=np.hstack((np.asarray(base,dtype=float),sparse)); y=np.asarray(labels); groups=np.asarray(groups); hard=np.asarray(hard)
    tr,te=next(GroupShuffleSplit(test_size=.25,n_splits=1,random_state=42).split(X,y,groups))
    neg=int((y[tr]==0).sum()); pos=int((y[tr]==1).sum()); spw=neg/max(1,pos)
    model=XGBClassifier(n_estimators=100,max_depth=4,learning_rate=.06,subsample=.85,colsample_bytree=.8,min_child_weight=2,reg_lambda=3,reg_alpha=.2,gamma=.1,scale_pos_weight=spw,eval_metric='logloss',random_state=42,n_jobs=2)
    model.fit(X[tr],y[tr]); prob=model.predict_proba(X[te])[:,1]; pred=(prob>=.5).astype(int)
    tn,fp,fn,tp=confusion_matrix(y[te],pred,labels=[0,1]).ravel(); hmask=hard[te] & (y[te]==0)
    metrics={'accuracy':float(accuracy_score(y[te],pred)),'precision':float(precision_score(y[te],pred,zero_division=0)),'recall':float(recall_score(y[te],pred,zero_division=0)),'f1':float(f1_score(y[te],pred,zero_division=0)),'roc_auc':float(roc_auc_score(y[te],prob)),'hard_benign_fpr':float(((pred==1)&hmask).sum()/max(1,hmask.sum())),'test_samples':int(len(te)),'train_samples':int(len(tr)),'scale_pos_weight':float(spw),'confusion_matrix':{'tn':int(tn),'fp':int(fp),'fn':int(fn),'tp':int(tp)}}
    out=ROOT/'models'; out.mkdir(exist_ok=True); joblib.dump(model,out/'model.joblib'); joblib.dump(vectorizer,out/'vectorizer.joblib'); (out/'schema.json').write_text(json.dumps(schema,indent=2)); (out/'metrics.json').write_text(json.dumps(metrics,indent=2)); print(json.dumps(metrics,indent=2)); print(f'Saved model, vectorizer, schema, and metrics to {out}')
    return metrics
if __name__=='__main__':main(sys.argv[1] if len(sys.argv)>1 else None)
