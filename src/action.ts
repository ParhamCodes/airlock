import * as core from "@actions/core"
import * as github from "@actions/github"
import {parseWorkflow} from "./parse.ts"
import {analyze, type Severity} from "./analyze.ts"
import {renderPrComment, MARKER, type FileReport} from "./report.ts"
const WF_PREFIX=".github/workflows/"
type Octokit=ReturnType<typeof github.getOctokit>
async function contentAt(octokit:Octokit, owner:string, repo:string, path:string, ref:string):Promise<string|undefined>{
  try{
    const res=await octokit.rest.repos.getContent({owner, repo, path, ref})
    const data=res.data as {content?:string,encoding?:string}
    if(!data.content)return undefined
    return Buffer.from(data.content, (data.encoding as BufferEncoding)||"base64").toString("utf8")
  }catch{return undefined}
}
async function upsertComment(octokit:Octokit, owner:string, repo:string, issue_number:number, body:string):Promise<void>{
  const comments=await octokit.paginate(octokit.rest.issues.listComments, {owner, repo, issue_number, per_page:100})
  const existing=comments.find(c=>typeof c.body==="string"&&c.body.includes(MARKER))
  if(existing)await octokit.rest.issues.updateComment({owner, repo, comment_id:existing.id, body})
  else await octokit.rest.issues.createComment({owner, repo, issue_number, body})
}
async function run():Promise<void>{
  const token=core.getInput("github-token")||process.env.GITHUB_TOKEN||""
  const failOn=(core.getInput("fail-on")||"none").toLowerCase()
  const ctx=github.context
  const pr=ctx.payload.pull_request
  if(!pr){core.info("Airlock: not a pull_request event, nothing to do.");return}
  const {owner, repo}=ctx.repo
  const octokit=github.getOctokit(token)
  const files=await octokit.paginate(octokit.rest.pulls.listFiles, {owner, repo, pull_number:pr.number, per_page:100})
  const wf=files.filter(f=>f.filename.startsWith(WF_PREFIX)&&f.status!=="removed")
  if(wf.length===0){core.info("Airlock: no workflow files changed in this PR.");return}
  const baseSha=(pr.base as {sha:string}).sha
  const headSha=(pr.head as {sha:string}).sha
  const reports:FileReport[]=[]
  for(const f of wf){
    const afterSrc=await contentAt(octokit, owner, repo, f.filename, headSha)
    if(!afterSrc)continue
    const beforeSrc=f.status==="added"?undefined:await contentAt(octokit, owner, repo, f.filename, baseSha)
    const after=parseWorkflow(afterSrc)
    const before=beforeSrc?parseWorkflow(beforeSrc):undefined
    reports.push({file:f.filename, before, after, findings:analyze(before, after, {owner})})
  }
  if(reports.length===0){core.info("Airlock: could not read changed workflow files.");return}
  await upsertComment(octokit, owner, repo, pr.number, renderPrComment(reports, {owner}))
  const c:Record<Severity,number>={high:0,medium:0,low:0}
  for(const r of reports)for(const fi of r.findings)c[fi.severity]++
  core.info(`Airlock: ${c.high} high, ${c.medium} medium, ${c.low} low across ${reports.length} file(s).`)
  core.setOutput("high", c.high)
  core.setOutput("total", c.high+c.medium+c.low)
  if((failOn==="high"&&c.high>0)||(failOn==="any"&&c.high+c.medium+c.low>0))core.setFailed(`Airlock: ${c.high} high-severity CI trust change(s) in this PR.`)
}
run().catch(e=>core.setFailed(e instanceof Error?e.message:String(e)))
