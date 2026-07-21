import type {WorkflowModel, ActionRef} from "./parse.ts"
import {type Finding, type Severity, firstPartySet, isThirdParty, DANGEROUS_TRIGGERS} from "./analyze.ts"
const ICON:Record<Severity,string>={high:"🔴",medium:"🟠",low:"🟡"}
function sanId(s:string):string{return s.replace(/[^A-Za-z0-9]/g,"_")}
function sanLabel(s:string):string{return s.replace(/["()]/g,"").slice(0,42)}
function tableText(s:string):string{return s.replace(/\|/g,"\\|").replace(/\r?\n/g,"<br>")}
function actionKey(a:ActionRef):string{return a.docker?`docker://${a.repo.replace(/@sha256:[0-9a-f]{64}$/i,"").replace(/:([^/:]+)$/,"")}`.toLowerCase():`${a.owner}/${a.repo}`.toLowerCase()}
function actionLabel(a:ActionRef):string{return a.docker?a.raw:`${a.owner}/${a.repo}${a.pinned?"":" @"+a.ref}`}
function counts(findings:Finding[]):Record<Severity,number>{
  const c:Record<Severity,number>={high:0,medium:0,low:0}
  for(const f of findings)c[f.severity]++
  return c
}
function summaryLine(findings:Finding[]):string{
  if(findings.length===0)return "✅ No new trust or privilege changes detected in this PR's workflows."
  const c=counts(findings)
  const parts:string[]=[]
  if(c.high)parts.push(`🔴 ${c.high} high`)
  if(c.medium)parts.push(`🟠 ${c.medium} medium`)
  if(c.low)parts.push(`🟡 ${c.low} low`)
  return `**${findings.length} finding${findings.length===1?"":"s"}** · ${parts.join(" · ")}`
}
function mermaid(before:WorkflowModel|undefined, after:WorkflowModel, owner?:string):string{
  const fp=firstPartySet(owner)
  const beforeTriggers=new Set(before?.triggers??[])
  const beforeKeys=new Set((before?before.jobs.flatMap(j=>j.steps):[]).map(s=>s.action).filter(a=>isThirdParty(a,fp)).map(a=>actionKey(a!)))
  const lines=["```mermaid","graph LR"]
  const trig=after.triggers.slice(0,5)
  trig.forEach((t,i)=>{
    const danger=DANGEROUS_TRIGGERS.has(t)
    const isNew=!beforeTriggers.has(t)
    const cls=danger?"danger":isNew?"added":"ok"
    lines.push(`  t${i}["${sanLabel(t)}${danger?" ⚠":""}"]:::${cls}`)
  })
  after.jobs.slice(0,6).forEach((j,ji)=>{
    const jid=`j_${ji}_${sanId(j.id)}`
    lines.push(`  ${jid}(["${sanLabel(j.id)}"]):::job`)
    trig.forEach((_,ti)=>lines.push(`  t${ti} --> ${jid}`))
    const tp=j.steps.map(s=>s.action).filter(a=>isThirdParty(a,fp)) as ActionRef[]
    const seen=new Set<string>()
    let ai=0
    for(const a of tp){
      const key=a.raw
      if(seen.has(key))continue
      seen.add(key)
      if(ai>=4)break
      const isNew=!beforeKeys.has(actionKey(a))
      const cls=(!a.pinned&&isNew)?"danger":isNew?"added":a.pinned?"ok":"warn"
      const aid=`${jid}_a${ai}`
      lines.push(`  ${aid}["${sanLabel(actionLabel(a))}${a.pinned?" 📌":" ⚠"}"]:::${cls}`)
      lines.push(`  ${jid} --> ${aid}`)
      if(j.secrets.length>0){
        const sid=`${jid}_s`
        lines.push(`  ${aid} -.->|reads| ${sid}`)
      }
      ai++
    }
    if(j.secrets.length>0){
      const sid=`${jid}_s`
      lines.push(`  ${sid}[["🔑 ${sanLabel(j.secrets.slice(0,4).join(", "))}"]]:::secret`)
    }
  })
  lines.push("  classDef ok fill:#e8f0eb,stroke:#0f6b4f,color:#1c2320")
  lines.push("  classDef added fill:#fff4e0,stroke:#b8860b,color:#1c2320")
  lines.push("  classDef danger fill:#fde2e1,stroke:#c0392b,color:#1c2320")
  lines.push("  classDef warn fill:#fff4e0,stroke:#c0392b,color:#1c2320")
  lines.push("  classDef job fill:#eef1f6,stroke:#33415c,color:#1c2320")
  lines.push("  classDef secret fill:#f3e8f6,stroke:#7d3c98,color:#1c2320")
  lines.push("```")
  return lines.join("\n")
}
const FOOTER="<sub>Airlock maps what your CI trusts and can do. New third-party code, broadened permissions, dangerous triggers, and secret exposure are the paths supply-chain attacks take.</sub>"
export const MARKER="<!-- airlock-ci -->"
export interface FileReport{file:string,before?:WorkflowModel,after:WorkflowModel,findings:Finding[]}
function body(before:WorkflowModel|undefined, after:WorkflowModel, findings:Finding[], owner?:string):string[]{
  const out:string[]=[summaryLine(findings), ""]
  if(findings.length>0){
    out.push("| | Finding |", "|--|--|")
    for(const f of findings)out.push(`| ${ICON[f.severity]} | **${tableText(f.title)}**<br>${tableText(f.detail)} |`)
    out.push("", mermaid(before, after, owner), "")
  }
  return out
}
export function renderMarkdown(before:WorkflowModel|undefined, after:WorkflowModel, findings:Finding[], opts:{owner?:string,file?:string}={}):string{
  const out=["## 🔐 Airlock — CI trust surface"]
  if(opts.file)out.push(`\`${opts.file}\``)
  out.push("", ...body(before, after, findings, opts.owner), FOOTER)
  return out.join("\n")
}
export function renderPrComment(reports:FileReport[], opts:{owner?:string}={}):string{
  const c:Record<Severity,number>={high:0,medium:0,low:0}
  for(const r of reports)for(const f of r.findings)c[f.severity]++
  const total=c.high+c.medium+c.low
  const out=[MARKER, "## 🔐 Airlock — CI trust surface", ""]
  if(total===0){
    out.push("✅ This PR touches workflow files but introduces no new trust or privilege risk.", "", FOOTER)
    return out.join("\n")
  }
  const parts:string[]=[]
  if(c.high)parts.push(`🔴 ${c.high} high`)
  if(c.medium)parts.push(`🟠 ${c.medium} medium`)
  if(c.low)parts.push(`🟡 ${c.low} low`)
  out.push(`**${total} finding${total===1?"":"s"} across ${reports.length} workflow file${reports.length===1?"":"s"}** · ${parts.join(" · ")}`, "")
  for(const r of reports){
    if(r.findings.length===0)continue
    out.push(`### \`${r.file}\``, "", ...body(r.before, r.after, r.findings, opts.owner))
  }
  out.push(FOOTER)
  return out.join("\n")
}
