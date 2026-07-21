#!/usr/bin/env -S npx tsx
import {readFileSync} from "node:fs"
import {parseWorkflow} from "./parse.ts"
import {analyze} from "./analyze.ts"
import {renderMarkdown} from "./report.ts"
function getFlag(argv:string[], name:string):string|undefined{
  const i=argv.indexOf(name)
  return i>=0?argv[i+1]:undefined
}
function main():void{
  const argv=process.argv.slice(2)
  const owner=getFlag(argv, "--owner")
  const files=argv.filter((a,i)=>!a.startsWith("--")&&argv[i-1]!=="--owner")
  if(files.length===0){
    console.error("usage: airlock [--owner <org>] <after.yml>            # audit one workflow")
    console.error("       airlock [--owner <org>] <before.yml> <after.yml>  # diff a change")
    process.exit(2)
  }
  const after=parseWorkflow(readFileSync(files[files.length-1], "utf8"))
  const before=files.length>=2?parseWorkflow(readFileSync(files[0], "utf8")):undefined
  const findings=analyze(before, after, {owner})
  console.log(renderMarkdown(before, after, findings, {owner, file:files[files.length-1]}))
  process.exit(findings.some(f=>f.severity==="high")?1:0)
}
main()
