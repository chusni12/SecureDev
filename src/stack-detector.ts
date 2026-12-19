import fs from 'node:fs';
import path from 'node:path';
import type {
  DetectedCloud,
  DetectedDatabase,
  DetectedFramework,
  DetectedOrm,
  PackageManager,
  StackProfile,
} from './types.js';
import {
  detectProductionDomainConfigured,
  parseEnvFile,
  readFileSafe,
  resolveEffectiveProjectRoot,
} from './utils.js';
import { inspectStackFreshnessOffline } from './scanners/stack-freshness.js';

interface PkgJsonLike {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
}

function collectAllDeps(targetDir: string): Set<string> {
  const deps = new Set<string>();
  const pkgCandidates = [
    path.join(targetDir, 'package.json'),
    path.join(targetDir, 'client', 'package.json'),
    path.join(targetDir, 'server', 'package.json'),
    path.join(targetDir, 'api', 'package.json'),
    path.join(targetDir, 'web', 'package.json'),
    path.join(targetDir, 'backend', 'package.json'),
    path.join(targetDir, 'worker', 'package.json'),
    path.join(targetDir, 'cloudflare-worker', 'package.json'),
  ];

  for (const pkgPath of pkgCandidates) {
    const content = readFileSafe(pkgPath);
    if (!content) continue;
    try {
      const parsed = JSON.parse(content) as PkgJsonLike;
      for (const group of [parsed.dependencies, parsed.devDependencies, parsed.peerDependencies]) {
        if (!group) continue;
        for (const name of Object.keys(group)) {
          deps.add(name.toLowerCase());
        }
      }
    } catch {
      // Ignore malformed package.json
    }
  }
  return deps;
}

function detectPackageManager(targetDir: string): PackageManager {
  if (fs.existsSync(path.join(targetDir, 'bun.lock')) || fs.existsSync(path.join(targetDir, 'bun.lockb'))) {
    return 'bun';
  }
  if (fs.existsSync(path.join(targetDir, 'pnpm-lock.yaml'))) return 'pnpm';
  if (fs.existsSync(path.join(targetDir, 'yarn.lock'))) return 'yarn';
  if (fs.existsSync(path.join(targetDir, 'package-lock.json')) || fs.existsSync(path.join(targetDir, 'package.json'))) {
    return 'npm';
  }
  return 'none';
}

export function detectProjectStack(rawTargetDir: string): StackProfile {
  const { resolvedPath: targetDir } = resolveEffectiveProjectRoot(rawTargetDir);
  const databases = new Set<DetectedDatabase>();
  const orms = new Set<DetectedOrm>();
  const clouds = new Set<DetectedCloud>();
  const frameworks = new Set<DetectedFramework>();
  const languages = new Set<string>();

  const deps = collectAllDeps(targetDir);
  const hasAnyDep = (patterns: string[]) =>
    patterns.some((p) => {
      if (p.endsWith('*')) {
        const prefix = p.slice(0, -1);
        for (const d of deps) {
          if (d.startsWith(prefix)) return true;
        }
        return false;
      }
      return deps.has(p);
    });

  // Languages
  if (fs.existsSync(path.join(targetDir, 'tsconfig.json')) || hasAnyDep(['typescript'])) {
    languages.add('TypeScript');
  }
  if (fs.existsSync(path.join(targetDir, 'package.json'))) {
    languages.add('JavaScript/Node.js');
  }
  if (
    fs.existsSync(path.join(targetDir, 'requirements.txt')) ||
    fs.existsSync(path.join(targetDir, 'pyproject.toml'))
  ) {
    languages.add('Python');
  }
  if (fs.existsSync(path.join(targetDir, 'go.mod'))) languages.add('Go');
  if (fs.existsSync(path.join(targetDir, 'Cargo.toml'))) languages.add('Rust');
  if (fs.existsSync(path.join(targetDir, 'composer.json'))) languages.add('PHP');

  // --- Supabase ---
  if (
    hasAnyDep(['@supabase/supabase-js', '@supabase/ssr', '@supabase/auth-helpers-*', 'supabase']) ||
    fs.existsSync(path.join(targetDir, 'supabase'))
  ) {
    databases.add('supabase');
    databases.add('postgresql');
    clouds.add('supabase');
  }

  // --- MongoDB / Mongoose ---
  if (hasAnyDep(['mongoose', 'mongodb', '@typegoose/typegoose', 'mikro-orm/mongodb'])) {
    databases.add('mongodb');
    if (hasAnyDep(['mongoose', '@typegoose/typegoose'])) {
      orms.add('mongoose');
    }
  }

  // --- Cloudflare (Workers, D1, KV, R2) ---
  const wranglerFiles = [
    path.join(targetDir, 'wrangler.toml'),
    path.join(targetDir, 'wrangler.jsonc'),
    path.join(targetDir, 'wrangler.json'),
    path.join(targetDir, 'cloudflare-worker', 'wrangler.toml'),
    path.join(targetDir, 'cloudflare-worker', 'wrangler.jsonc'),
  ].filter((p) => fs.existsSync(p));

  if (
    wranglerFiles.length > 0 ||
    hasAnyDep(['wrangler', '@cloudflare/workers-types', '@cloudflare/vite-plugin', '@opennextjs/cloudflare', 'itty-router'])
  ) {
    clouds.add('cloudflare');
    for (const wf of wranglerFiles) {
      const content = readFileSafe(wf) || '';
      if (/d1_databases/i.test(content)) databases.add('cloudflare-d1');
      if (/kv_namespaces/i.test(content)) databases.add('cloudflare-kv');
      if (/r2_buckets/i.test(content)) databases.add('cloudflare-r2');
    }
  }

  // --- Firebase ---
  const hasFirestoreRules = fs.existsSync(path.join(targetDir, 'firestore.rules'));
  const hasRtdbRules = fs.existsSync(path.join(targetDir, 'database.rules.json'));
  const hasStorageRules = fs.existsSync(path.join(targetDir, 'storage.rules'));
  const hasFirebaseJson = fs.existsSync(path.join(targetDir, 'firebase.json'));

  if (
    hasFirebaseJson ||
    hasFirestoreRules ||
    hasRtdbRules ||
    hasStorageRules ||
    hasAnyDep(['firebase', 'firebase-admin', 'firebase-functions', '@angular/fire', 'react-firebase-hooks'])
  ) {
    clouds.add('firebase');
    if (hasFirestoreRules || hasAnyDep(['firebase', 'firebase-admin', '@google-cloud/firestore'])) {
      databases.add('firebase-firestore');
    }
    if (hasRtdbRules) databases.add('firebase-rtdb');
    if (hasStorageRules) databases.add('firebase-storage');
  }

  // --- SQL Databases & ORMs ---
  if (hasAnyDep(['prisma', '@prisma/client']) || fs.existsSync(path.join(targetDir, 'prisma', 'schema.prisma'))) {
    orms.add('prisma');
    const schema = readFileSafe(path.join(targetDir, 'prisma', 'schema.prisma')) || '';
    const provMatch = schema.match(/provider\s*=\s*"(postgresql|postgres|mysql|sqlite|mongodb|cockroachdb|sqlserver)"/i);
    if (provMatch) {
      const prov = provMatch[1].toLowerCase();
      if (prov === 'postgresql' || prov === 'postgres' || prov === 'cockroachdb') databases.add('postgresql');
      else if (prov === 'mysql') databases.add('mysql');
      else if (prov === 'sqlite') databases.add('sqlite');
      else if (prov === 'mongodb') databases.add('mongodb');
    }
  }

  if (
    hasAnyDep(['drizzle-orm', 'drizzle-kit']) ||
    fs.existsSync(path.join(targetDir, 'drizzle.config.ts')) ||
    fs.existsSync(path.join(targetDir, 'drizzle.config.js'))
  ) {
    orms.add('drizzle');
  }
  if (hasAnyDep(['typeorm'])) orms.add('typeorm');
  if (hasAnyDep(['sequelize'])) orms.add('sequelize');
  if (hasAnyDep(['knex'])) orms.add('knex');
  if (hasAnyDep(['kysely'])) orms.add('kysely');

  if (hasAnyDep(['pg', 'postgres', '@neondatabase/serverless', '@vercel/postgres', 'pg-promise'])) {
    databases.add('postgresql');
  }
  if (hasAnyDep(['@neondatabase/serverless'])) databases.add('neon');
  if (hasAnyDep(['@planetscale/database'])) {
    databases.add('planetscale');
    databases.add('mysql');
  }
  if (hasAnyDep(['mysql', 'mysql2', 'mariadb'])) databases.add('mysql');
  if (hasAnyDep(['better-sqlite3', 'sqlite3', 'sqlite', 'sql.js'])) databases.add('sqlite');
  if (hasAnyDep(['@libsql/client'])) {
    databases.add('turso');
    databases.add('sqlite');
  }

  // --- Redis / Upstash ---
  if (hasAnyDep(['redis', 'ioredis', '@upstash/redis', '@upstash/ratelimit'])) {
    databases.add('redis');
    if (hasAnyDep(['@upstash/redis', '@upstash/ratelimit'])) {
      databases.add('upstash');
    }
  }

  // --- AWS (DynamoDB / S3) ---
  if (hasAnyDep(['aws-sdk', '@aws-sdk/*'])) {
    clouds.add('aws');
    if (hasAnyDep(['@aws-sdk/client-dynamodb', '@aws-sdk/lib-dynamodb', 'dynamodb-toolbox', 'dynamoose'])) {
      databases.add('dynamodb');
    }
    if (hasAnyDep(['@aws-sdk/client-s3', '@aws-sdk/s3-request-presigner'])) {
      databases.add('s3');
    }
  }

  // --- Docker / Terraform / Vercel ---
  const hasDocker =
    fs.existsSync(path.join(targetDir, 'Dockerfile')) ||
    fs.existsSync(path.join(targetDir, 'docker-compose.yml')) ||
    fs.existsSync(path.join(targetDir, 'docker-compose.yaml')) ||
    fs.existsSync(path.join(targetDir, 'compose.yml')) ||
    fs.existsSync(path.join(targetDir, 'compose.yaml'));
  if (hasDocker) clouds.add('docker');

  if (fs.existsSync(path.join(targetDir, 'vercel.json')) || hasAnyDep(['@vercel/*'])) {
    clouds.add('vercel');
  }

  try {
    const rootEntries = fs.readdirSync(targetDir);
    if (rootEntries.some((f) => f.endsWith('.tf'))) {
      clouds.add('terraform');
    }
  } catch {
    // ignore
  }

  // Inspect .env* keys to catch databases not listed in JS package.json (e.g. Python/Go/multi-repo)
  const envCandidates = ['.env', '.env.local', '.env.production', '.env.example', '.dev.vars'];
  for (const envName of envCandidates) {
    const content = readFileSafe(path.join(targetDir, envName));
    if (!content) continue;
    const entries = parseEnvFile(content);
    for (const e of entries) {
      const k = e.key.toUpperCase();
      const v = e.value.toLowerCase();
      if (k.includes('SUPABASE')) {
        databases.add('supabase');
        clouds.add('supabase');
      }
      if (k.includes('MONGO') || v.startsWith('mongodb://') || v.startsWith('mongodb+srv://')) {
        databases.add('mongodb');
      }
      if (k.includes('POSTGRES') || v.startsWith('postgres://') || v.startsWith('postgresql://')) {
        databases.add('postgresql');
      }
      if (k.includes('MYSQL') || v.startsWith('mysql://')) {
        databases.add('mysql');
      }
      if (k.includes('REDIS') || v.startsWith('redis://') || v.startsWith('rediss://')) {
        databases.add('redis');
      }
      if (k.includes('UPSTASH')) {
        databases.add('upstash');
        databases.add('redis');
      }
      if (k.includes('TURSO') || k.includes('LIBSQL') || v.startsWith('libsql://')) {
        databases.add('turso');
        databases.add('sqlite');
      }
      if (k.includes('NEON') || v.includes('.neon.tech')) {
        databases.add('neon');
        databases.add('postgresql');
      }
      if (k.includes('FIREBASE')) {
        clouds.add('firebase');
      }
      if (k.includes('CLOUDFLARE') || k.includes('CF_ACCOUNT') || k.includes('R2_')) {
        clouds.add('cloudflare');
      }
      if (k.includes('AWS_') || k.includes('DYNAMODB')) {
        clouds.add('aws');
      }
    }
  }

  // --- Frameworks ---
  if (hasAnyDep(['next'])) frameworks.add('nextjs');
  if (hasAnyDep(['nuxt'])) frameworks.add('nuxt');
  if (hasAnyDep(['astro'])) frameworks.add('astro');
  if (hasAnyDep(['@sveltejs/kit'])) frameworks.add('sveltekit');
  if (hasAnyDep(['@remix-run/*'])) frameworks.add('remix');
  if (hasAnyDep(['@tanstack/react-start', '@tanstack/start'])) frameworks.add('tanstack-start');
  if (hasAnyDep(['vite'])) frameworks.add('vite');
  if (hasAnyDep(['express'])) frameworks.add('express');
  if (hasAnyDep(['fastify'])) frameworks.add('fastify');
  if (hasAnyDep(['hono'])) frameworks.add('hono');
  if (hasAnyDep(['@nestjs/core'])) frameworks.add('nestjs');
  if (hasAnyDep(['lovable-tagger']) || fs.existsSync(path.join(targetDir, 'lovable-assets'))) {
    frameworks.add('lovable');
  }
  if (frameworks.size === 0 && fs.existsSync(path.join(targetDir, 'package.json'))) {
    frameworks.add('node');
  }

  return {
    databases: Array.from(databases).sort(),
    orms: Array.from(orms).sort(),
    clouds: Array.from(clouds).sort(),
    frameworks: Array.from(frameworks).sort(),
    packageManager: detectPackageManager(targetDir),
    languages: Array.from(languages).sort(),
    hasDocker,
    productionTarget: detectProductionDomainConfigured(targetDir),
    freshness: inspectStackFreshnessOffline(targetDir),
  };
}
