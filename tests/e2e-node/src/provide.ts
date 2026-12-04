import { existsSync, writeFileSync } from 'node:fs'
import { NodeKeyStore } from '@kokuin/node'
import { AsyncEntry } from '@napi-rs/keyring'

const args = process.argv.slice(2)
if (args.length < 4) {
  throw new Error('usage: provide.ts <service> <keyID> <startFile> <readyFile> [lockPath]')
}
const [service, keyID, startFile, readyFile, lockPath] = args as [
  string,
  string,
  string,
  string,
  string?,
]

async function waitForStart(): Promise<void> {
  await new AsyncEntry(service, `${keyID}.warmup`).getPassword()
  writeFileSync(readyFile, '')
  while (!existsSync(startFile)) {}
}

async function main(): Promise<void> {
  const store = NodeKeyStore.open(lockPath ? { service, lockPath } : { service })
  await waitForStart()
  const identity = await store.provideIdentity(keyID)
  process.stdout.write(JSON.stringify({ did: identity.id }))
}

main().catch((error) => {
  process.stdout.write(JSON.stringify({ error: String(error) }))
  process.exit(1)
})
