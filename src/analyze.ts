import type {WorkflowModel, JobModel, ActionRef, Perm} from "./parse.ts"
export type Severity="high"|"medium"|"low"
export interface Finding{severity:Severity,title:string,detail:string}
export const DANGEROUS_TRIGGERS=new Set(["pull_request_target", "workflow_run"])
const DEFAULT_FIRST_PARTY=new Set(["actions", "github"])
export function firstPartySet(owner?:string):Set<string>{
  const s=new Set(DEFAULT_FIRST_PARTY)
  if(owner)s.add(owner.toLowerCase())
  return s
}
export function isThirdParty(a:ActionRef|undefined, firstParty:Set<string>):boolean{
  if(!a||a.local)return false
  return a.docker||!firstParty.has(a.owner.toLowerCase())
}
export function thirdPartyActions(m:WorkflowModel, firstParty:Set<string>):ActionRef[]{
  const out:ActionRef[]=[]
  for(const j of m.jobs)for(const st of j.steps)if(isThirdParty(st.action, firstParty))out.push(st.action!)
  return out
}
function actionKey(a:ActionRef):string{return a.docker?`docker://${a.repo.replace(/@sha256:[0-9a-f]{64}$/i,"").replace(/:([^/:]+)$/,"")}`.toLowerCase():`${a.owner}/${a.repo}`.toLowerCase()}
function actionLabel(a:ActionRef, withRef=true):string{return a.docker?a.raw:`${a.owner}/${a.repo}${withRef?"@"+a.ref:""}`}
export function writeScopes(p:Perm):string[]{
  if(p==="write-all")return ["all"]
  if(p==="read-all"||p===undefined)return []
  return Object.keys(p).filter(k=>String(p[k]).includes("write"))
}
function jobThirdParty(j:JobModel, firstParty:Set<string>):ActionRef[]{
  const out:ActionRef[]=[]
  for(const st of j.steps)if(isThirdParty(st.action, firstParty))out.push(st.action!)
  return out
}
export function analyze(before:WorkflowModel|undefined, after:WorkflowModel, opts:{owner?:string}={}):Finding[]{
  const firstParty=firstPartySet(opts.owner)
  const findings:Finding[]=[]
  const beforeTriggers=new Set(before?.triggers??[])
  for(const t of after.triggers)if(DANGEROUS_TRIGGERS.has(t)&&!beforeTriggers.has(t))findings.push({severity:"high",title:`Dangerous trigger \`${t}\` added`,detail:t==="pull_request_target"?"Runs with repository write access and secrets in the context of the base repo, even for pull requests from forks. A malicious PR can exfiltrate secrets if it also checks out and runs untrusted code.":"Runs in a privileged context after another workflow completes, with access to secrets and a read/write token."})
  const beforeActions=new Map<string,Set<string>>()
  for(const a of before?thirdPartyActions(before, firstParty):[]){
    const key=actionKey(a)
    const refs=beforeActions.get(key)??new Set<string>()
    refs.add(a.raw)
    beforeActions.set(key,refs)
  }
  const afterActions=new Map<string,ActionRef[]>()
  for(const a of thirdPartyActions(after, firstParty)){
    const key=actionKey(a)
    afterActions.set(key,[...(afterActions.get(key)??[]),a])
  }
  for(const [key,actions] of afterActions){
    const unpinned=actions.find(a=>!a.pinned)
    const a=unpinned??actions[0]
    const beforeRefs=beforeActions.get(key)
    if(!beforeRefs&&unpinned)findings.push({severity:"high",title:`New third-party action \`${actionLabel(a)}\` is not pinned`,detail:a.docker?"It is referenced by a mutable tag, so the image it runs can be changed at any time by its owner (or an attacker who compromises it). Pin it to an immutable digest.":"It is referenced by a mutable tag or branch, so the code it runs can be changed at any time by its owner (or an attacker who compromises it). Pin it to a full commit SHA."})
    else if(!beforeRefs)findings.push({severity:"medium",title:`New third-party action \`${actionLabel(a,false)}\` added`,detail:a.docker?"A new external image now runs inside your CI. It is pinned to an immutable digest, which is good; still confirm you trust the source.":"A new external party now runs inside your CI. It is pinned to a commit SHA, which is good; still confirm you trust the source."})
    else if(unpinned&&actions.some(current=>!beforeRefs.has(current.raw)))findings.push({severity:"low",title:`Third-party action \`${actionLabel(a)}\` remains unpinned`,detail:a.docker?"Existing image referenced by a mutable tag. Consider pinning to a digest.":"Existing dependency referenced by a mutable tag. Consider pinning to a SHA."})
  }
  escalations(before, after, findings)
  for(const j of after.jobs){
    const tp=jobThirdParty(j, firstParty)
    if(tp.length===0||j.secrets.length===0)continue
    const bj=before?.jobs.find(b=>b.id===j.id)
    const bTp=bj?jobThirdParty(bj, firstParty):[]
    const bKeys=new Set(bTp.map(actionKey))
    const bSecrets=new Set(bj?.secrets??[])
    const newlyExposed=j.secrets.some(s=>!bSecrets.has(s))
    const newlyTrusted=tp.some(a=>!bKeys.has(actionKey(a)))
    if(!bj||newlyTrusted||newlyExposed)findings.push({severity:"high",title:`Secrets reachable by third-party code in job \`${j.id}\``,detail:`Secret(s) ${j.secrets.map(s=>"`"+s+"`").join(", ")} are used in a job that runs third-party action(s) ${tp.map(a=>"`"+actionLabel(a,false)+"`").join(", ")}. A compromised or malicious action in this job could read them.`})
  }
  const order:Record<Severity,number>={high:0,medium:1,low:2}
  return findings.sort((x,y)=>order[x.severity]-order[y.severity])
}
function escalations(before:WorkflowModel|undefined, after:WorkflowModel, findings:Finding[]):void{
  const beforeTop=new Set(writeScopes(before?.permissions))
  const topNew=new Set<string>()
  for(const s of writeScopes(after.permissions)){
    if(beforeTop.has("all")||beforeTop.has(s))continue
    topNew.add(s)
    findings.push({severity:"high",title:s==="all"?"Workflow granted `write-all` permissions":`Workflow now grants write access to \`${s}\``,detail:"Top-level token permissions were broadened. A broader token increases what a compromised step can do to your repository."})
  }
  for(const j of after.jobs){
    const explicitAfter=j.permissions!==undefined
    const bj=before?.jobs.find(b=>b.id===j.id)
    const explicitBefore=bj!==undefined&&bj.permissions!==undefined
    if(!explicitAfter&&!explicitBefore)continue
    const bScopes=new Set(writeScopes(explicitBefore?bj!.permissions:before?.permissions))
    for(const s of writeScopes(explicitAfter?j.permissions:after.permissions)){
      if(bScopes.has("all")||bScopes.has(s))continue
      if(!explicitAfter&&(topNew.has("all")||topNew.has(s)))continue
      findings.push({severity:"medium",title:s==="all"?`Job \`${j.id}\` granted \`write-all\` permissions`:`Job \`${j.id}\` now grants write access to \`${s}\``,detail:"Job-level token permissions were broadened."})
    }
  }
}
