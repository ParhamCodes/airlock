import assert from "node:assert/strict"
import test from "node:test"
import {analyze} from "./analyze.ts"
import {parseWorkflow} from "./parse.ts"
const SHA="0123456789abcdef0123456789abcdef01234567"

test("reports newly added dangerous triggers only",()=>{
  const before=parseWorkflow("on: pull_request\njobs: {}")
  const after=parseWorkflow("on: [pull_request, pull_request_target, workflow_run]\njobs: {}")
  const titles=analyze(before, after).map(f=>f.title)
  assert.deepEqual(titles,["Dangerous trigger `pull_request_target` added", "Dangerous trigger `workflow_run` added"])
  assert.equal(analyze(after, parseWorkflow("on: [pull_request, pull_request_target, workflow_run]\njobs: {}")).filter(f=>f.title.startsWith("Dangerous trigger")).length,0)
})

test("reports a new unpinned third-party action as high",()=>{
  const findings=analyze(parseWorkflow("on: push\njobs: {}"),parseWorkflow("on: push\njobs:\n  build:\n    steps:\n      - uses: vendor/tool@v1"))
  assert.equal(findings.length,1)
  assert.equal(findings[0].severity,"high")
  assert.match(findings[0].title,/is not pinned$/)
})

test("reports a new pinned third-party action as medium",()=>{
  const findings=analyze(parseWorkflow("on: push\njobs: {}"),parseWorkflow(`on: push
jobs:
  build:
    steps:
      - uses: vendor/tool@${SHA}`))
  assert.equal(findings.length,1)
  assert.equal(findings[0].severity,"medium")
  assert.match(findings[0].title,/added$/)
})

test("reports a changed existing action that remains unpinned as low",()=>{
  const before=parseWorkflow("on: push\njobs:\n  build:\n    steps:\n      - uses: vendor/tool@v1")
  const after=parseWorkflow("on: push\njobs:\n  build:\n    steps:\n      - uses: vendor/tool@v2")
  const findings=analyze(before, after)
  assert.equal(findings.length,1)
  assert.equal(findings[0].severity,"low")
  assert.match(findings[0].title,/remains unpinned$/)
})

test("never reports built-in or configured owner actions as third-party",()=>{
  const after=parseWorkflow("on: push\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: github/codeql-action@v3\n      - uses: Acme/internal-action@main")
  assert.deepEqual(analyze(undefined, after, {owner:"acme"}),[])
})

test("prioritizes an unpinned reference when the same new action appears at multiple refs",()=>{
  const pinnedFirst=parseWorkflow(`on: push
jobs:
  build:
    steps:
      - uses: vendor/tool@${SHA}
      - uses: vendor/tool@main`)
  const unpinnedFirst=parseWorkflow(`on: push
jobs:
  build:
    steps:
      - uses: vendor/tool@main
      - uses: vendor/tool@${SHA}`)
  for(const after of [pinnedFirst,unpinnedFirst]){
    const findings=analyze(undefined, after)
    assert.equal(findings.length,1)
    assert.equal(findings[0].severity,"high")
    assert.match(findings[0].title,/@main/)
  }
})

test("reports Docker actions but ignores local actions",()=>{
  const after=parseWorkflow("on: push\njobs:\n  build:\n    steps:\n      - uses: docker://ghcr.io/vendor/tool:latest\n      - uses: ./.github/actions/local")
  const findings=analyze(undefined, after)
  assert.equal(findings.length,1)
  assert.equal(findings[0].severity,"high")
  assert.match(findings[0].title,/docker:\/\/ghcr.io\/vendor\/tool:latest/)
})

test("reports third-party reusable workflows and their reachable secrets",()=>{
  const after=parseWorkflow("on: push\njobs:\n  call:\n    uses: vendor/automation/.github/workflows/build.yml@main\n    secrets:\n      token: ${{ secrets.REUSABLE_TOKEN }}")
  const findings=analyze(undefined, after)
  assert.equal(findings.length,2)
  assert.ok(findings.some(f=>f.title.includes("vendor/automation@main")))
  assert.ok(findings.some(f=>f.title.startsWith("Secrets reachable")&&f.detail.includes("`REUSABLE_TOKEN`")))
})

test("reports top-level write escalation as high without false-firing on existing or narrowed writes",()=>{
  const read=parseWorkflow("on: push\npermissions: read-all\njobs: {}")
  const write=parseWorkflow("on: push\npermissions:\n  contents: write\njobs: {}")
  const escalation=analyze(read, write)
  assert.equal(escalation.length,1)
  assert.equal(escalation[0].severity,"high")
  assert.equal(escalation[0].title,"Workflow now grants write access to `contents`")
  assert.deepEqual(analyze(write, parseWorkflow("on: push\npermissions:\n  contents: write\njobs: {}")),[])
  assert.deepEqual(analyze(parseWorkflow("on: push\npermissions: write-all\njobs: {}"),write),[])
})

test("reports job-level write escalation as medium without false-firing on existing or narrowed writes",()=>{
  const read=parseWorkflow("on: push\njobs:\n  build:\n    permissions:\n      issues: read\n    steps: []")
  const write=parseWorkflow("on: push\njobs:\n  build:\n    permissions:\n      issues: write\n    steps: []")
  const escalation=analyze(read, write)
  assert.equal(escalation.length,1)
  assert.equal(escalation[0].severity,"medium")
  assert.equal(escalation[0].title,"Job `build` now grants write access to `issues`")
  assert.deepEqual(analyze(write, parseWorkflow("on: push\njobs:\n  build:\n    permissions:\n      issues: write\n    steps: []")),[])
  assert.deepEqual(analyze(parseWorkflow("on: push\njobs:\n  build:\n    permissions: write-all\n    steps: []"),write),[])
})

test("reports inherited job permission escalation",()=>{
  const before=parseWorkflow("on: push\npermissions:\n  contents: write\njobs:\n  build:\n    permissions:\n      contents: read\n    steps: []")
  const after=parseWorkflow("on: push\npermissions:\n  contents: write\njobs:\n  build:\n    steps: []")
  const findings=analyze(before, after)
  assert.equal(findings.length,1)
  assert.equal(findings[0].severity,"medium")
  assert.equal(findings[0].title,"Job `build` now grants write access to `contents`")
})

test("does not report moving unchanged effective write permission from workflow to job",()=>{
  const before=parseWorkflow("on: push\npermissions:\n  contents: write\njobs:\n  build:\n    steps: []")
  const after=parseWorkflow("on: push\npermissions: read-all\njobs:\n  build:\n    permissions:\n      contents: write\n    steps: []")
  assert.deepEqual(analyze(before, after),[])
})

test("does not report a new job that only inherits unchanged workflow permissions",()=>{
  const before=parseWorkflow("on: push\npermissions:\n  contents: write\njobs: {}")
  const after=parseWorkflow("on: push\npermissions:\n  contents: write\njobs:\n  deploy:\n    steps: []")
  assert.deepEqual(analyze(before, after),[])
})

test("reports top-level and job-level write-all",()=>{
  const findings=analyze(parseWorkflow("on: push\njobs:\n  build:\n    steps: []"),parseWorkflow("on: push\npermissions: write-all\njobs:\n  build:\n    permissions: write-all\n    steps: []"))
  assert.deepEqual(findings.map(f=>[f.severity,f.title]),[["high", "Workflow granted `write-all` permissions"], ["medium", "Job `build` granted `write-all` permissions"]])
})

test("reports secret reachability only in jobs containing third-party code",()=>{
  const after=parseWorkflow(`on: push
jobs:
  first-party:
    steps:
      - uses: actions/checkout@v4
        with:
          token: \${{ secrets.FIRST_PARTY_TOKEN }}
  run-only:
    steps:
      - run: echo "\${{ secrets.RUN_TOKEN }}"
  no-secret:
    steps:
      - uses: vendor/no-secret@v1
  exposed:
    steps:
      - uses: vendor/exposed@v1
      - run: echo "\${{ secrets.EXPOSED_TOKEN }}"`)
  const findings=analyze(undefined, after).filter(f=>f.title.startsWith("Secrets reachable"))
  assert.equal(findings.length,1)
  assert.match(findings[0].title,/`exposed`/)
})

test("reports a newly exposed secret to an existing third-party job",()=>{
  const before=parseWorkflow("on: push\njobs:\n  build:\n    steps:\n      - uses: vendor/tool@v1")
  const after=parseWorkflow(`on: push
jobs:
  build:
    steps:
      - uses: vendor/tool@v1
      - run: echo "\${{ secrets.NEW_TOKEN }}"`)
  const findings=analyze(before, after).filter(f=>f.title.startsWith("Secrets reachable"))
  assert.equal(findings.length,1)
  assert.match(findings[0].detail,/`NEW_TOKEN`/)
})

test("reports existing secrets exposed to a newly added third-party in the same job",()=>{
  const before=parseWorkflow(`on: push
jobs:
  build:
    steps:
      - uses: existing/tool@v1
      - run: echo "\${{ secrets.DEPLOY_TOKEN }}"`)
  const after=parseWorkflow(`on: push
jobs:
  build:
    steps:
      - uses: existing/tool@v1
      - uses: newcomer/tool@${SHA}
      - run: echo "\${{ secrets.DEPLOY_TOKEN }}"`)
  const findings=analyze(before, after).filter(f=>f.title.startsWith("Secrets reachable"))
  assert.equal(findings.length,1)
  assert.match(findings[0].detail,/`newcomer\/tool`/)
})

test("audit mode treats triggers, actions, permissions, and secret exposure as new",()=>{
  const after=parseWorkflow(`on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    permissions:
      issues: write
    steps:
      - uses: vendor/unpinned@v1
      - uses: vendor/pinned@${SHA}
      - run: echo "\${{ secrets.AUDIT_TOKEN }}"`)
  const findings=analyze(undefined, after)
  assert.equal(findings.length,6)
  assert.ok(findings.some(f=>f.title==="Dangerous trigger `pull_request_target` added"))
  assert.ok(findings.some(f=>f.title.includes("vendor/unpinned@v1")&&f.severity==="high"))
  assert.ok(findings.some(f=>f.title.includes("vendor/pinned")&&f.severity==="medium"))
  assert.ok(findings.some(f=>f.title==="Workflow now grants write access to `contents`"))
  assert.ok(findings.some(f=>f.title==="Job `build` now grants write access to `issues`"))
  assert.ok(findings.some(f=>f.title.startsWith("Secrets reachable")))
})

test("identical before and after workflows produce no findings",()=>{
  const source=`on: pull_request_target
permissions: write-all
jobs:
  build:
    permissions: write-all
    steps:
      - uses: vendor/tool@v1
      - run: echo "\${{ secrets.EXISTING_TOKEN }}"`
  assert.deepEqual(analyze(parseWorkflow(source),parseWorkflow(source)),[])
})

test("sorts findings by high, medium, then low severity",()=>{
  const before=parseWorkflow("on: pull_request\njobs:\n  build:\n    steps:\n      - uses: vendor/tool@v1")
  const after=parseWorkflow("on: pull_request_target\npermissions:\n  contents: write\njobs:\n  build:\n    permissions:\n      issues: write\n    steps:\n      - uses: vendor/tool@v2")
  assert.deepEqual(analyze(before, after).map(f=>f.severity),["high", "high", "medium", "low"])
})
