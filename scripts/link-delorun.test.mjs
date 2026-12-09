import assert from 'node:assert/strict'
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { checkoutPackages, declaredPackages, linkDelorun } from './link-delorun.mjs'

const temporary = []
after(() => { for (const root of temporary) rmSync(root, { recursive: true, force: true }) })

/** Write a package manifest, making its folder. */
function writePackage(directory, manifest) {
  mkdirSync(directory, { recursive: true })
  writeFileSync(join(directory, 'package.json'), `${JSON.stringify(manifest)}\n`)
}

/**
 * A Delorun checkout with two built `@deepseek-ai` packages, one unbuilt one, one in an install that is never searched,
 * and a package of another scope; and a plugin whose `npm ci` installed its two declared packages from npm.
 */
function fixture({ built = true } = {}) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'link-delorun-')))
  temporary.push(root)
  const checkout = join(root, 'code')
  const typed = { exports: { '.': { types: './lib/types/index.d.ts', default: './lib/index.js' } } }
  writePackage(join(checkout, 'packages', 'sandbox', 'sandbox'), { name: '@deepseek-ai/dsh-sandbox', ...typed })
  writePackage(join(checkout, 'vendor', 'cordis'), { name: '@deepseek-ai/cordis', types: 'lib/index.d.ts' })
  writePackage(join(checkout, 'packages', 'sandbox', 'unused'), { name: '@deepseek-ai/dsh-unused', ...typed })
  writePackage(join(checkout, 'packages', 'x', 'node_modules', '@deepseek-ai', 'dsh-fs'), { name: '@deepseek-ai/dsh-fs' })
  writePackage(join(checkout, 'packages', 'other'), { name: '@delorun/other' })
  if (built) {
    mkdirSync(join(checkout, 'packages', 'sandbox', 'sandbox', 'lib', 'types'), { recursive: true })
    writeFileSync(join(checkout, 'packages', 'sandbox', 'sandbox', 'lib', 'types', 'index.d.ts'), 'export {}\n')
    mkdirSync(join(checkout, 'vendor', 'cordis', 'lib'), { recursive: true })
    writeFileSync(join(checkout, 'vendor', 'cordis', 'lib', 'index.d.ts'), 'export {}\n')
  }
  const plugin = join(root, 'plugins', 'plugins', 'audit')
  writePackage(plugin, {
    name: 'audit',
    dependencies: { yaml: '2.9.1' },
    devDependencies: { '@deepseek-ai/dsh-sandbox': '^0.2.2', '@deepseek-ai/cordis': '~4.1.0', '@deepseek-ai/dsh-fs': '^0.2.2', typescript: '^6.0.3' },
  })
  for (const name of ['dsh-sandbox', 'cordis', 'dsh-fs']) writePackage(join(plugin, 'node_modules', '@deepseek-ai', name), { name: `@deepseek-ai/${name}`, from: 'npm' })
  return { checkout, plugin }
}

describe('link-delorun', () => {
  it('names the @deepseek-ai packages a plugin declares, in any dependency field', () => {
    assert.deepEqual(declaredPackages({ dependencies: { '@deepseek-ai/b': '1' }, devDependencies: { '@deepseek-ai/a': '1', yaml: '1' }, peerDependencies: { '@deepseek-ai/b': '1' } }), ['@deepseek-ai/a', '@deepseek-ai/b'])
  })

  it('finds a checkout\'s @deepseek-ai packages under packages/ and vendor/, never inside an install', () => {
    const { checkout } = fixture()
    assert.deepEqual([...checkoutPackages(checkout).keys()].sort(), ['@deepseek-ai/cordis', '@deepseek-ai/dsh-sandbox', '@deepseek-ai/dsh-unused'])
  })

  it('links each declared package the checkout has, and leaves the others as npm installed them', () => {
    const { checkout, plugin } = fixture()
    assert.deepEqual(linkDelorun(plugin, checkout), { linked: ['@deepseek-ai/cordis', '@deepseek-ai/dsh-sandbox'], missing: ['@deepseek-ai/dsh-fs'] })
    const installed = (name) => join(plugin, 'node_modules', '@deepseek-ai', name)
    assert.equal(lstatSync(installed('dsh-sandbox')).isSymbolicLink(), true)
    assert.equal(realpathSync(installed('dsh-sandbox')), join(checkout, 'packages', 'sandbox', 'sandbox'))
    assert.equal(realpathSync(installed('cordis')), join(checkout, 'vendor', 'cordis'))
    assert.equal(JSON.parse(readFileSync(join(installed('dsh-fs'), 'package.json'), 'utf8')).from, 'npm')
    assert.equal(existsSync(installed('dsh-unused')), false)
    // Run again, it links the same.
    assert.deepEqual(linkDelorun(plugin, checkout).linked, ['@deepseek-ai/cordis', '@deepseek-ai/dsh-sandbox'])
    assert.equal(realpathSync(installed('dsh-sandbox')), join(checkout, 'packages', 'sandbox', 'sandbox'))
  })

  it('refuses an unbuilt checkout, a folder that is no checkout, and a plugin with nothing installed, and links nothing', () => {
    const unbuilt = fixture({ built: false })
    assert.throws(() => linkDelorun(unbuilt.plugin, unbuilt.checkout), /is not built \(@deepseek-ai\/cordis, @deepseek-ai\/dsh-sandbox have no types\): run pnpm run build:artifacts in it/)
    assert.equal(lstatSync(join(unbuilt.plugin, 'node_modules', '@deepseek-ai', 'dsh-sandbox')).isSymbolicLink(), false)
    const { plugin } = fixture()
    assert.throws(() => linkDelorun(plugin, join(plugin, '..')), /holds no @deepseek-ai\/ package: name a Delorun checkout/)
    rmSync(join(plugin, 'node_modules'), { recursive: true })
    assert.throws(() => linkDelorun(plugin, unbuilt.checkout), /has no node_modules: run npm ci in it first/)
  })
})
