import type { SecurityFinding, SecurityPillarResult, SecurityStatus, StackProfile } from '../../types.js';
import { clampScore } from '../../utils.js';
import { scanSupabase, type SubScannerResult } from './supabase.js';
import { scanMongoDB } from './mongodb.js';
import { scanCloudflare } from './cloudflare.js';
import { scanFirebase } from './firebase.js';
import { scanSqlAndOrm } from './sql-orm.js';
import { scanRedis } from './redis.js';
import { scanCloudAndInfra } from './cloud-infra.js';

export async function auditDatabaseSecurity(
  targetDir: string,
  stack: StackProfile
): Promise<SecurityPillarResult> {
  const startTime = Date.now();
  const tasks: Promise<SubScannerResult>[] = [];
  const activeProviders: string[] = [];

  const hasSupabase = stack.databases.includes('supabase') || stack.clouds.includes('supabase');
  const hasMongo = stack.databases.includes('mongodb') || stack.orms.includes('mongoose');
  const hasCloudflare =
    stack.clouds.includes('cloudflare') ||
    stack.databases.includes('cloudflare-d1') ||
    stack.databases.includes('cloudflare-kv') ||
    stack.databases.includes('cloudflare-r2');
  const hasFirebase =
    stack.clouds.includes('firebase') ||
    stack.databases.includes('firebase-firestore') ||
    stack.databases.includes('firebase-rtdb') ||
    stack.databases.includes('firebase-storage');
  const hasSqlOrm =
    stack.orms.some((o) => ['prisma', 'drizzle', 'typeorm', 'sequelize', 'knex', 'kysely'].includes(o)) ||
    stack.databases.some((d) => ['postgresql', 'mysql', 'sqlite', 'turso', 'neon', 'planetscale'].includes(d));
  const hasRedis = stack.databases.includes('redis') || stack.databases.includes('upstash');
  const hasCloudInfra =
    stack.hasDocker ||
    stack.clouds.includes('aws') ||
    stack.clouds.includes('terraform') ||
    stack.databases.includes('dynamodb') ||
    stack.databases.includes('s3');

  if (hasSupabase) {
    activeProviders.push('Supabase/RLS');
    tasks.push(scanSupabase(targetDir));
  }
  if (hasMongo) {
    activeProviders.push('MongoDB/Mongoose');
    tasks.push(scanMongoDB(targetDir));
  }
  if (hasCloudflare) {
    activeProviders.push('Cloudflare (Wrangler/D1/R2/KV)');
    tasks.push(scanCloudflare(targetDir));
  }
  if (hasFirebase) {
    activeProviders.push('Firebase (Firestore/RTDB/Storage)');
    tasks.push(scanFirebase(targetDir));
  }
  if (hasSqlOrm) {
    activeProviders.push('SQL/ORM');
    tasks.push(scanSqlAndOrm(targetDir, stack));
  }
  if (hasRedis) {
    activeProviders.push('Redis/Upstash');
    tasks.push(scanRedis(targetDir, stack));
  }
  if (hasCloudInfra) {
    activeProviders.push('AWS/Docker/IaC');
    tasks.push(scanCloudAndInfra(targetDir, stack));
  }

  if (tasks.length === 0) {
    const findings: SecurityFinding[] = [
      {
        id: 'db-not-applicable',
        category: 'database-security',
        provider: 'universal',
        level: 'info',
        title: 'Tidak Ada Database/Storage Khusus Terdeteksi pada Proyek Ini',
        detail:
          'ScrDev tidak mendeteksi Supabase, MongoDB, Cloudflare D1/R2/KV, Firebase, SQL/ORM, Redis, AWS, maupun Docker di proyek ini — dilewati tanpa false positive.',
      },
    ];
    return {
      id: 'database-security',
      name: 'Keamanan Basis Data, Storage & Infra',
      description:
        'Audit multi-database otomatis: Supabase/PG RLS, MongoDB NoSQLi, Cloudflare D1/Wrangler/R2, Firebase Rules, Prisma/Drizzle/SQL, Redis, AWS & Docker',
      status: 'passed',
      score: 100,
      summary: 'Tidak ada konfigurasi database/storage yang memerlukan audit pada proyek ini.',
      findings,
      durationMs: Date.now() - startTime,
    };
  }

  const results = await Promise.all(tasks);
  const findings: SecurityFinding[] = [];
  let totalPenalty = 0;
  let hasCritical = false;
  let hasWarning = false;

  for (const res of results) {
    findings.push(...res.findings);
    totalPenalty += res.penalty;
    if (res.hasCritical) hasCritical = true;
    if (res.hasWarning) hasWarning = true;
  }

  let status: SecurityStatus = 'passed';
  if (hasCritical) status = 'failed';
  else if (hasWarning) status = 'warning';

  const criticalCount = findings.filter((f) => f.level === 'critical').length;
  const warningCount = findings.filter((f) => f.level === 'warning').length;
  const providerList = activeProviders.join(', ');

  return {
    id: 'database-security',
    name: 'Keamanan Basis Data, Storage & Infra',
    description: `Audit otomatis lintas stack aktif: ${providerList}`,
    status,
    score: clampScore(100 - totalPenalty),
    summary:
      status === 'passed'
        ? `Seluruh lapisan database & infra terdeteksi (${providerList}) lolos audit tanpa celah kritis maupun peringatan.`
        : status === 'warning'
        ? `Audit ${providerList} selesai dengan ${warningCount} peringatan keamanan yang disarankan diperbaiki.`
        : `Ditemukan ${criticalCount} celah kritis dan ${warningCount} peringatan pada lapisan database/infra (${providerList}).`,
    findings,
    durationMs: Date.now() - startTime,
  };
}
