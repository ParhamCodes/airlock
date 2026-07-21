import {parse} from "yaml"
export type Perm=Record<string,string>|"read-all"|"write-all"|undefined
export interface ActionRef{raw:string,owner:string,repo:string,ref:string,pinned:boolean,local:boolean,docker:boolean}
export interface StepModel{uses?:string,action?:ActionRef,run?:string,secrets:string[]}
export interface JobModel{id:string,permissions:Perm,steps:StepModel[],secrets:string[]}
export interface WorkflowModel{name?:string,triggers:string[],permissions:Perm,jobs:JobModel[]}
const EXPRESSION_RE=/\$\{\{([\s\S]*?)\}\}/g
const SECRET_RE=/(?:^|[^A-Za-z0-9_])secrets(?:\.([A-Za-z0-9_]+)|\[\s*["']([A-Za-z0-9_]+)["']\s*\])/g
function secretsIn(node:unknown):string[]{
  const out=new Set<string>()
  const pending=[node]
  while(pending.length>0){
    const value=pending.pop()
    if(typeof value==="string"){
      let expression:RegExpExecArray|null
      EXPRESSION_RE.lastIndex=0
      while((expression=EXPRESSION_RE.exec(value))!==null){
        let secret:RegExpExecArray|null
        SECRET_RE.lastIndex=0
        while((secret=SECRET_RE.exec(expression[1]))!==null)out.add(secret[1]??secret[2])
      }
    }else if(Array.isArray(value))pending.push(...[...value].reverse())
    else if(value&&typeof value==="object")pending.push(...Object.values(value).reverse())
  }
  return [...out]
}
export function parseActionRef(uses:string):ActionRef|undefined{
  if(uses.startsWith("."))return {raw:uses,owner:"",repo:"",ref:"",pinned:false,local:true,docker:false}
  if(uses.startsWith("docker://"))return {raw:uses,owner:"",repo:uses.slice(9),ref:"",pinned:/@sha256:[0-9a-f]{64}$/i.test(uses),local:false,docker:true}
  const at=uses.lastIndexOf("@")
  if(at<0)return undefined
  const path=uses.slice(0,at)
  const ref=uses.slice(at+1)
  const parts=path.split("/")
  const pinned=/^[0-9a-f]{40}$/i.test(ref)
  return {raw:uses,owner:parts[0]??"",repo:parts[1]??"",ref,pinned,local:false,docker:false}
}
function triggersOf(on:unknown):string[]{
  if(typeof on==="string")return [on]
  if(Array.isArray(on))return on.map(String)
  if(on&&typeof on==="object")return Object.keys(on as Record<string,unknown>)
  return []
}
function permOf(p:unknown):Perm{
  if(p===undefined||p===null)return undefined
  if(typeof p==="string")return p==="read-all"||p==="write-all"?p:undefined
  if(typeof p==="object")return p as Record<string,string>
  return undefined
}
export function parseWorkflow(src:string):WorkflowModel{
  const doc=(parse(src)??{})as Record<string,any>
  const jobsRaw=(doc.jobs??{})as Record<string,any>
  const jobs:JobModel[]=[]
  for(const id of Object.keys(jobsRaw)){
    const j=jobsRaw[id]??{}
    const steps:StepModel[]=[]
    const jobUses=typeof j.uses==="string"?j.uses:undefined
    if(jobUses)steps.push({uses:jobUses,action:parseActionRef(jobUses),secrets:secretsIn(j)})
    for(const st of (j.steps??[])as any[]){
      const uses=typeof st?.uses==="string"?st.uses:undefined
      steps.push({uses,action:uses?parseActionRef(uses):undefined,run:typeof st?.run==="string"?st.run:undefined,secrets:secretsIn(st)})
    }
    jobs.push({id,permissions:permOf(j.permissions),steps,secrets:secretsIn(j)})
  }
  return {name:typeof doc.name==="string"?doc.name:undefined,triggers:triggersOf(doc.on),permissions:permOf(doc.permissions),jobs}
}
