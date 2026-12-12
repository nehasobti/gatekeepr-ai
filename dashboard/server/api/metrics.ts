import { inMemoryDb } from '../db/memory';
import { getDb } from '../db';

export default defineEventHandler(async () => {
  const runs = inMemoryDb.auditRuns;
  const repos = inMemoryDb.repositories;
  const demoData = !getDb();
  const cfg = useRuntimeConfig();
  const readOnly = Boolean(
    cfg.readOnly ||
      process.env.GK_DASHBOARD_READ_ONLY === 'true' ||
      process.env.NUXT_PUBLIC_READ_ONLY === 'true'
  );

  const totalAudits = runs.length;
  const passCount = runs.filter((r) => r.verdict === 'PASS').length;
  const failCount = runs.filter((r) => r.verdict === 'FAIL').length;
  const passRate = totalAudits > 0 ? Math.round((passCount / totalAudits) * 100) : 100;
  const latestModel = runs.length > 0 ? runs[0].model || null : null;

  let totalCostAccumulator = 0;
  let pricedAuditsCount = 0;
  let unpricedAuditsCount = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  let totalCachedTokens = 0;
  let totalIssuesBlocked = 0;

  const categoryMap: Record<string, number> = {};
  const severityMap: Record<string, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };

  const repoStats: Record<
    string,
    {
      repoId: string;
      name: string;
      totalAudits: number;
      passedAudits: number;
      totalCostAccumulator: number;
      pricedAudits: number;
      unpricedAudits: number;
      totalFindings: number;
    }
  > = {};

  for (const repo of repos) {
    repoStats[repo.id] = {
      repoId: repo.id,
      name: repo.name,
      totalAudits: 0,
      passedAudits: 0,
      totalCostAccumulator: 0,
      pricedAudits: 0,
      unpricedAudits: 0,
      totalFindings: 0,
    };
  }

  for (const run of runs) {
    const hasCost = run.estimatedCostUsd !== null && run.estimatedCostUsd !== undefined;
    if (hasCost) {
      totalCostAccumulator += Number(run.estimatedCostUsd);
      pricedAuditsCount += 1;
    } else {
      unpricedAuditsCount += 1;
    }

    totalInputTokens += run.inputTokens || 0;
    totalOutputTokens += run.outputTokens || 0;
    totalCachedTokens += run.cachedTokens || 0;

    if (repoStats[run.repoId]) {
      repoStats[run.repoId].totalAudits += 1;
      if (run.verdict === 'PASS') {
        repoStats[run.repoId].passedAudits += 1;
      }
      if (hasCost) {
        repoStats[run.repoId].totalCostAccumulator += Number(run.estimatedCostUsd);
        repoStats[run.repoId].pricedAudits += 1;
      } else {
        repoStats[run.repoId].unpricedAudits += 1;
      }
    }

    for (const f of run.findings) {
      totalIssuesBlocked += 1;
      const cat = f.category.toUpperCase();
      categoryMap[cat] = (categoryMap[cat] || 0) + 1;

      const sev = f.severity.toUpperCase();
      if (severityMap[sev] !== undefined) {
        severityMap[sev] += 1;
      }

      if (repoStats[run.repoId]) {
        repoStats[run.repoId].totalFindings += 1;
      }
    }
  }

  const topCategories = Object.entries(categoryMap)
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count);

  const reposSummary = Object.values(repoStats).map((r) => ({
    repoId: r.repoId,
    name: r.name,
    totalAudits: r.totalAudits,
    passedAudits: r.passedAudits,
    totalFindings: r.totalFindings,
    passRate: r.totalAudits > 0 ? Math.round((r.passedAudits / r.totalAudits) * 100) : 100,
    totalCostUsd: r.pricedAudits > 0 ? Number(r.totalCostAccumulator.toFixed(4)) : null,
    unpricedAudits: r.unpricedAudits,
  }));

  return {
    demoData,
    readOnly,
    latestModel,
    metrics: {
      totalAudits,
      passCount,
      failCount,
      passRate,
      totalIssuesBlocked,
      totalCostUsd: pricedAuditsCount > 0 ? Number(totalCostAccumulator.toFixed(4)) : null,
      pricedAuditsCount,
      unpricedAuditsCount,
      totalTokens: {
        input: totalInputTokens,
        output: totalOutputTokens,
        cached: totalCachedTokens,
      },
    },
    topCategories,
    severityBreakdown: severityMap,
    reposSummary,
  };
});
