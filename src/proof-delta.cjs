// Shared by the zero-dependency client and the composite Action.
function validProofDelta(sem) {
  return sem?.proof_delta_version === 2 &&
    Number.isSafeInteger(sem.head_lean_failed) && sem.head_lean_failed >= 0 &&
    typeof sem.lean_available === "boolean" && typeof sem.lean_error === "string" &&
    Array.isArray(sem.lost_proofs) && sem.lost_proofs.every(x => typeof x === "string") &&
    Array.isArray(sem.proof_changes) && sem.proof_changes.every(c =>
      c && typeof c.proof === "string" && typeof c.field === "string" &&
      Object.hasOwn(c, "before") && Object.hasOwn(c, "after") &&
      typeof c.review_required === "boolean"
    );
}

function comparisonCoverage(sem) {
  const comparisons = sem?.comparisons;
  const grades = ["complete", "incomplete"];
  if (comparisons !== undefined && (!Array.isArray(comparisons) || !comparisons.every(row =>
    row && grades.includes(row.coverage) &&
    [row.table, row.role, row.command].every(value => typeof value === "string") &&
    Array.isArray(row.directions) && row.directions.every(d => ["widened", "narrowed"].includes(d)) &&
    Array.isArray(row.changed_helpers) && row.changed_helpers.every(h => typeof h === "string")
  ))) return "invalid";
  if (sem?.scope_limits !== undefined && (!Array.isArray(sem.scope_limits) || !sem.scope_limits.every(v => typeof v === "string"))) return "invalid";
  if (sem?.comparison_coverage !== undefined && !grades.includes(sem.comparison_coverage)) return "invalid";
  if (sem?.scope_limits?.length || sem?.comparison_coverage === "incomplete" ||
      comparisons?.some(row => row.coverage === "incomplete") || sem?.skipped_opaque_comparisons?.length) {
    return "incomplete";
  }
  if (!comparisons || sem?.comparison_coverage === undefined) return "unknown";
  return "complete";
}

function boundedComment(text) {
  const limit = 60000;
  if (Buffer.byteLength(text) <= limit) return text;
  const suffix = "\n\nReport truncated. See the full workflow summary.\n";
  return Buffer.from(text).subarray(0, limit - Buffer.byteLength(suffix) - 4).toString("utf8") + suffix;
}

module.exports = { validProofDelta, comparisonCoverage, boundedComment };
