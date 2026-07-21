import assert from "node:assert/strict"
import test from "node:test"
import {parseWorkflow} from "./parse.ts"
import {renderMarkdown} from "./report.ts"
const FINDING={severity:"high" as const,title:"Test finding",detail:"Test detail"}
const SHA="0123456789abcdef0123456789abcdef01234567"

test("uses collision-safe Mermaid IDs for jobs",()=>{
  const after=parseWorkflow("on: push\njobs:\n  build-test:\n    steps:\n      - uses: vendor/one@v1\n  build_test:\n    steps:\n      - uses: vendor/two@v1")
  const markdown=renderMarkdown(undefined, after,[FINDING])
  assert.match(markdown,/j_0_build_test/)
  assert.match(markdown,/j_1_build_test/)
})

test("shows pinned and unpinned references to the same action",()=>{
  const after=parseWorkflow(`on: push
jobs:
  build:
    steps:
      - uses: vendor/tool@${SHA}
      - uses: vendor/tool@main`)
  const markdown=renderMarkdown(undefined, after,[FINDING])
  assert.match(markdown,/vendor\/tool @main/)
})

test("escapes Markdown table separators in findings",()=>{
  const after=parseWorkflow("on: push\njobs: {}")
  const markdown=renderMarkdown(undefined, after,[{severity:"high",title:"release|prod",detail:"line|detail"}])
  assert.match(markdown,/\*\*release\\\|prod\*\*<br>line\\\|detail/)
})
