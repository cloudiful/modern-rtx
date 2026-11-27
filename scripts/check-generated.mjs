// Regenerate the OpenAPI document and TypeScript types, then compare them with
// the committed artifacts. Any real drift fails the check; no fabricated pass.
import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, rmSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { artifactsMatch } from './generated-compare.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const scratch = path.join(root, '.cache/ai/native-mvp')
mkdirSync(scratch, { recursive: true })

const schemaPath = path.join(root, 'protocol/native-openapi.json')
const typesPath = path.join(root, 'apps/desktop/src/generated/native-api.d.ts')
const tempSchema = path.join(scratch, 'native-openapi.check.json')
const tempTypes = path.join(scratch, 'native-api.check.d.ts')

function run(command, args, cwd) {
  execFileSync(command, args, { cwd, stdio: 'inherit' })
}

const failures = []

try {
  run(
    'cargo',
    ['run', '-q', '-p', 'modern-rtx-server', '--', '--export-openapi', tempSchema],
    root,
  )
  if (!artifactsMatch(readFileSync(schemaPath, 'utf8'), readFileSync(tempSchema, 'utf8'))) {
    failures.push('protocol/native-openapi.json differs from a fresh cargo export')
  }

  run(
    'bun',
    ['run', 'generate:out', '--', tempTypes],
    path.join(root, 'apps/desktop/tools/typegen'),
  )
  if (!artifactsMatch(readFileSync(typesPath, 'utf8'), readFileSync(tempTypes, 'utf8'))) {
    failures.push('apps/desktop/src/generated/native-api.d.ts differs from a fresh generation')
  }
} finally {
  rmSync(tempSchema, { force: true })
  rmSync(tempTypes, { force: true })
}

if (failures.length > 0) {
  console.error('generated-artifact drift detected:')
  for (const failure of failures) console.error(`- ${failure}`)
  process.exit(1)
}

console.log('generated artifacts match their sources')
