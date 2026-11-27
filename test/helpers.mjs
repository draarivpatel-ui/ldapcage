export function findingCodes(report) {
  return report.findings.map((finding) => finding.code);
}

export function hasFinding(report, code) {
  return report.findings.some((finding) => finding.code === code);
}

export function countFinding(report, code) {
  return report.findings.filter((finding) => finding.code === code).length;
}

export function nestedFilter(depth, leaf = '(cn=x)') {
  let output = leaf;
  for (let index = 0; index < depth; index += 1) output = '(&' + output + ')';
  return output;
}

export function wideFilter(count, attribute = 'cn') {
  return '(&' + Array.from({ length: count }, (_, index) => '(' + attribute + '=v' + index + ')').join('') + ')';
}

export function repeatedWildcardFilter(count) {
  return '(cn=' + Array.from({ length: count }, (_, index) => 'v' + index).join('*') + ')';
}
