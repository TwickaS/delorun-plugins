#!/usr/bin/env node
/**
 * Link a plugin's `@deepseek-ai` packages to a Delorun checkout's own builds.
 *
 * A plugin that uses an interface Delorun added to an `@deepseek-ai` package, before any npm release carries it,
 * typechecks only against Delorun's packages. This script records how to get them: after `npm ci` in the plugin's
 * folder, it replaces each `@deepseek-ai` package the plugin's `package.json` names with a link to the package of the
 * same name in a Delorun checkout, so that the plugin's direct imports share one set of types. A package the checkout
 * does not have stays as npm installed it. `npm ci` puts every package back as the lockfile pins it.
 *
 * The checkout must be set up (`node delorun/apps/tools/src/setup-worktree.ts`) and built (`pnpm run build:artifacts`),
 * because each package's types are in its built `lib/`.
 *
 * Usage: node scripts/link-delorun.mjs <plugin folder> <delorun checkout>
 */
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

/** The npm scope whose packages Delorun builds from its own source. */
export const SCOPE = '@deepseek-ai/'

/** Directories of the checkout that hold `@deepseek-ai` packages. */
const SOURCE_ROOTS = ['packages', 'vendor']

/** Directories never searched for a package: installs, builds and history. */
const SKIPPED = new Set(['node_modules', 'lib', 'dist', '.git'])

/**
 * The `@deepseek-ai` packages a plugin names in its manifest.
 * @param manifest - the plugin's parsed `package.json`.
 * @returns the names, sorted.
 */
export function declaredPackages(manifest) {
  const names = new Set()
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    for (const name of Object.keys(manifest[field] ?? {})) {
      if (name.startsWith(SCOPE)) names.add(name)
    }
  }
  return [...names].sort()
}

/**
 * Every `@deepseek-ai` package a Delorun checkout holds, by name.
 * @param checkout - the checkout's root.
 * @returns each package's directory, by its name.
 */
export function checkoutPackages(checkout) {
  const found = new Map()
  const visit = (directory) => {
    let entries
    try {
      entries = readdirSync(directory, { withFileTypes: true })
    } catch {
      return
    }
    if (entries.some(entry => entry.isFile() && entry.name === 'package.json')) {
      const name = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8')).name
      if (typeof name === 'string' && name.startsWith(SCOPE) && !found.has(name)) found.set(name, directory)
    }
    for (const entry of entries) {
      if (entry.isDirectory() && !SKIPPED.has(entry.name)) visit(join(directory, entry.name))
    }
  }
  for (const root of SOURCE_ROOTS) visit(join(checkout, root))
  return found
}

/**
 * The file a package's manifest names for its types, which a build writes.
 * @param directory - the package's directory.
 * @returns the path, or undefined when the manifest names none.
 */
export function typesFile(directory) {
  const manifest = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8'))
  const root = manifest.exports?.['.']
  const types = (typeof root === 'object' && root !== null ? root.types : undefined) ?? manifest.types ?? manifest.typings
  return typeof types === 'string' ? join(directory, types) : undefined
}

/**
 * Link a plugin's declared `@deepseek-ai` packages to a checkout's.
 * @param plugin - the plugin's folder, where `npm ci` ran.
 * @param checkout - the Delorun checkout.
 * @returns the packages linked and the declared ones the checkout does not have.
 * @throws {Error} when the plugin has no installed dependencies, the folder is no Delorun checkout, or a package to
 * link is not built.
 */
export function linkDelorun(plugin, checkout) {
  const manifestPath = join(plugin, 'package.json')
  if (!existsSync(manifestPath)) throw new Error(`${plugin} has no package.json`)
  if (!existsSync(join(plugin, 'node_modules'))) throw new Error(`${plugin} has no node_modules: run npm ci in it first`)
  const available = checkoutPackages(checkout)
  if (available.size === 0) throw new Error(`${checkout} holds no ${SCOPE} package: name a Delorun checkout`)
  const linked = []
  const missing = []
  const unbuilt = []
  const wanted = declaredPackages(JSON.parse(readFileSync(manifestPath, 'utf8')))
  for (const name of wanted) {
    const directory = available.get(name)
    if (directory === undefined) {
      missing.push(name)
      continue
    }
    const types = typesFile(directory)
    if (types !== undefined && !existsSync(types)) unbuilt.push(name)
  }
  if (unbuilt.length > 0) {
    throw new Error(`${checkout} is not built (${unbuilt.join(', ')} have no types): run pnpm run build:artifacts in it`)
  }
  for (const name of wanted) {
    const directory = available.get(name)
    if (directory === undefined) continue
    const target = join(plugin, 'node_modules', name)
    mkdirSync(join(target, '..'), { recursive: true })
    if (existsSync(target) || isLink(target)) rmSync(target, { recursive: true, force: true })
    symlinkSync(relative(join(target, '..'), directory), target, 'dir')
    linked.push(name)
  }
  return { linked, missing }
}

/**
 * @param path - a path.
 * @returns whether it is a symbolic link, a dangling one included.
 */
function isLink(path) {
  try {
    return lstatSync(path).isSymbolicLink()
  } catch {
    return false
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [plugin, checkout] = process.argv.slice(2)
  if (plugin === undefined || checkout === undefined) {
    console.error('usage: node scripts/link-delorun.mjs <plugin folder> <delorun checkout>')
    process.exit(2)
  }
  try {
    const { linked, missing } = linkDelorun(resolve(plugin), resolve(checkout))
    console.log(`linked ${String(linked.length)} ${SCOPE} package(s) to ${resolve(checkout)}`)
    if (missing.length > 0) console.log(`left as npm installed them, because the checkout does not have them: ${missing.join(', ')}`)
  } catch (error) {
    console.error(`link-delorun: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  }
}
