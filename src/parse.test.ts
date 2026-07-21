import assert from "node:assert/strict"
import test from "node:test"
import {parseActionRef, parseWorkflow} from "./parse.ts"
const SHA="0123456789abcdef0123456789abcdef01234567"

test("parses on as string, array, and map",()=>{
  assert.deepEqual(parseWorkflow("on: push\njobs: {}").triggers,["push"])
  assert.deepEqual(parseWorkflow("on: [push, pull_request]\njobs: {}").triggers,["push", "pull_request"])
  assert.deepEqual(parseWorkflow("on:\n  push:\n  pull_request:\n    branches: [main]\njobs: {}").triggers,["push", "pull_request"])
})

test("parses map, read-all, write-all, and absent permissions",()=>{
  const mapped=parseWorkflow("permissions:\n  contents: read\n  issues: write\njobs:\n  build:\n    permissions:\n      checks: write\n    steps: []")
  assert.deepEqual(mapped.permissions,{contents:"read",issues:"write"})
  assert.deepEqual(mapped.jobs[0].permissions,{checks:"write"})
  assert.equal(parseWorkflow("permissions: read-all\njobs: {}").permissions,"read-all")
  assert.equal(parseWorkflow("permissions: write-all\njobs: {}").permissions,"write-all")
  assert.equal(parseWorkflow("jobs: {}").permissions,undefined)
})

test("classifies pinned, mutable, Docker, and local action references",()=>{
  assert.deepEqual(parseActionRef(`vendor/tool@${SHA}`),{raw:`vendor/tool@${SHA}`,owner:"vendor",repo:"tool",ref:SHA,pinned:true,local:false,docker:false})
  assert.equal(parseActionRef("vendor/tool@AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")?.pinned,true)
  assert.equal(parseActionRef("vendor/tool@v4")?.pinned,false)
  assert.equal(parseActionRef("vendor/tool@main")?.pinned,false)
  assert.deepEqual(parseActionRef("docker://ghcr.io/vendor/tool:latest"),{raw:"docker://ghcr.io/vendor/tool:latest",owner:"",repo:"ghcr.io/vendor/tool:latest",ref:"",pinned:false,local:false,docker:true})
  assert.deepEqual(parseActionRef("./.github/actions/check"),{raw:"./.github/actions/check",owner:"",repo:"",ref:"",pinned:false,local:true,docker:false})
})

test("extracts unique secrets from with, env, and run expressions",()=>{
  const parsed=parseWorkflow(`on: push
jobs:
  build:
    steps:
      - uses: vendor/tool@v1
        with:
          token: \${{ secrets.WITH_TOKEN }}
        env:
          TOKEN: \${{ secrets['ENV_TOKEN'] }}
      - run: |
          echo "\${{ secrets.RUN_TOKEN }}"
          echo "\${{ secrets["DOUBLE_TOKEN"] }}"
          echo "\${{ secrets.RUN_TOKEN }}"
          echo "mysecrets.FAKE"
          echo "secrets.NOT_AN_EXPRESSION"
`)
  assert.deepEqual(new Set(parsed.jobs[0].steps[0].secrets),new Set(["WITH_TOKEN", "ENV_TOKEN"]))
  assert.deepEqual(new Set(parsed.jobs[0].steps[1].secrets),new Set(["RUN_TOKEN", "DOUBLE_TOKEN"]))
  assert.deepEqual(new Set(parsed.jobs[0].secrets),new Set(["WITH_TOKEN", "ENV_TOKEN", "RUN_TOKEN", "DOUBLE_TOKEN"]))
})

test("parses jobs with no steps",()=>{
  const parsed=parseWorkflow("on: push\njobs:\n  build:\n    runs-on: ubuntu-latest")
  assert.equal(parsed.jobs[0].id,"build")
  assert.deepEqual(parsed.jobs[0].steps,[])
  assert.deepEqual(parsed.jobs[0].secrets,[])
})

test("parses reusable workflow calls as action references",()=>{
  const parsed=parseWorkflow("on: push\njobs:\n  call:\n    uses: vendor/automation/.github/workflows/build.yml@v1\n    secrets:\n      token: ${{ secrets.REUSABLE_TOKEN }}")
  assert.equal(parsed.jobs[0].steps[0].uses,"vendor/automation/.github/workflows/build.yml@v1")
  assert.equal(parsed.jobs[0].steps[0].action?.owner,"vendor")
  assert.equal(parsed.jobs[0].steps[0].action?.repo,"automation")
  assert.deepEqual(parsed.jobs[0].secrets,["REUSABLE_TOKEN"])
})
