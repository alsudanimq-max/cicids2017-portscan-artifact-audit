"""Bar chart of recall by scan type; needs the CSV written by 05_counterfactual_conditions.py."""
import pandas as pd, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt, numpy as np
R=pd.read_csv("counterfactual_extraction_emulation.csv")
conds=[("C0 current extractor (as published)","C0  As published (current extractor)"),
       ("C2 + padding counted as payload","C2  + padding counted as payload"),
       ("C3 + SYN/PSH swap only","C3  + SYN/PSH flag swap"),
       ("C4 + padding-as-payload + SYN/PSH swap","C4  + both artifacts")]
scans=["TCP SYN","TCP Connect","FIN","NULL","XMAS","UDP"]
cols=["#2a78d6","#eb6834","#1baf7a","#eda100"]
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":9})
fig,ax=plt.subplots(figsize=(7.2,3.4),dpi=300)
w=0.19; x=np.arange(len(scans))
for i,((key,lab),c) in enumerate(zip(conds,cols)):
    v=[R.loc[R.condition==key,s].values[0] for s in scans]
    xs=x+(i-1.5)*(w+0.012)
    bars=ax.bar(xs,v,w,color=c,label=lab,edgecolor="white",linewidth=0.8,zorder=3)
    for xx,vv in zip(xs,v):
        if vv>=1: ax.text(xx,vv+1.5,f"{vv:.1f}",ha="center",va="bottom",fontsize=6.5,color="#333",rotation=90)
        else: ax.text(xx,1.2,("0" if vv==0 else f"{vv:.1f}"),ha="center",va="bottom",fontsize=5.5,color="#8a8a85")
ax.set_xticks(x); ax.set_xticklabels(scans); ax.set_ylim(0,118); ax.set_ylabel("Detection rate (recall, %)")
ax.set_yticks([0,25,50,75,100]); ax.grid(axis="y",color="#e5e5e2",linewidth=0.6,zorder=0)
for s in ["top","right"]: ax.spines[s].set_visible(False)
ax.spines["left"].set_color("#999"); ax.spines["bottom"].set_color("#999"); ax.tick_params(colors="#333")
ax.legend(loc="upper center",bbox_to_anchor=(0.5,-0.13),ncol=2,frameon=False,fontsize=7.5)
fig.tight_layout(); fig.savefig("fig_extraction_artifact_counterfactual.png",bbox_inches="tight"); print("ok")
