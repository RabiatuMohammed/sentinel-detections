// Parses .kql files with Microsoft's Kusto.Language and reports syntax + semantic
// diagnostics against a hand-written subset of the Sentinel schema: only the tables
// and columns the queries in this repo use. A pass means the syntax is valid and every
// table, column and function resolves against that subset; it does not run the query.
// Usage: node validate.js <file.kql> [more.kql ...]
//        node tools/validate.js $(git ls-files '*.kql')
const fs = require("fs");
require("@kusto/language-service-next/bridge.min.js");
require("@kusto/language-service-next/Kusto.Language.Bridge.min.js");
const K = Kusto.Language;
const S = K.Symbols;

const T = { s: S.ScalarTypes.String, d: S.ScalarTypes.DateTime, dyn: S.ScalarTypes.Dynamic,
            i: S.ScalarTypes.Int, b: S.ScalarTypes.Bool, r: S.ScalarTypes.Real };
const table = (name, cols) =>
  new S.TableSymbol.$ctor4(name, cols.map(([n, t]) => new S.ColumnSymbol(n, T[t])));

const officeActivity = table("OfficeActivity", [
  ["TimeGenerated","d"],["Operation","s"],["OfficeWorkload","s"],["RecordType","s"],
  ["UserId","s"],["UserType","s"],["ClientIP","s"],["Site_Url","s"],["Site_","s"],["SourceRecordId","s"],["SourceRelativeUrl","s"],
  ["SourceFileName","s"],["SourceFileExtension","s"],["OfficeObjectId","s"],["UserAgent","s"],
  ["OfficeId","s"],["OrganizationId","s"]]);
const signinLogs = table("SigninLogs", [
  ["TimeGenerated","d"],["UserPrincipalName","s"],["UserId","s"],["IPAddress","s"],
  ["ResultType","s"],["AppDisplayName","s"],["Location","s"],["LocationDetails","dyn"],
  ["AutonomousSystemNumber","s"],["RiskLevelDuringSignIn","s"],["UserType","s"],
  ["ResultDescription","s"],["DeviceDetail","dyn"],["Type","s"]]);
const aadNonInteractive = table("AADNonInteractiveUserSignInLogs", [
  ["TimeGenerated","d"],["UserPrincipalName","s"],["UserId","s"],["IPAddress","s"],
  ["ResultType","s"],["AppDisplayName","s"],["Location","s"],["AutonomousSystemNumber","s"],["Type","s"]]);
const usage = table("Usage", [
  ["TimeGenerated","d"],["DataType","s"],["Quantity","r"],["IsBillable","b"],["Solution","s"],["Type","s"]]);
const auditLogs = table("AuditLogs", [
  ["TimeGenerated","d"],["OperationName","s"],["Result","s"],["Category","s"],["ActivityDisplayName","s"],
  ["TargetResources","dyn"],["InitiatedBy","dyn"],["CorrelationId","s"],["LoggedByService","s"],["Type","s"]]);
const watchlist = table("Watchlist", [
  ["TimeGenerated","d"],["WatchlistAlias","s"],["WatchlistName","s"],["SearchKey","s"],
  ["WatchlistItem","dyn"],["_DTItemId","s"],["_DTItemStatus","s"],["Type","s"]]);
// Tables named only in fuzzy unions (A03, DA-02); TimeGenerated is the only column those queries read.
const timeOnly = name => table(name, [["TimeGenerated","d"],["Type","s"]]);

const db = new S.DatabaseSymbol.ctor("workspace", [officeActivity, signinLogs, aadNonInteractive,
  usage, auditLogs, watchlist, timeOnly("AzureActivity"), timeOnly("DeviceProcessEvents"),
  timeOnly("DeviceLogonEvents"), timeOnly("MicrosoftGraphActivityLogs")]);
const globals = K.GlobalState.Default.WithDatabase(db);

// Stub for the Sentinel workspace function _GetWatchlist (validation only).
const STUB = "let _GetWatchlist = (alias:string) { datatable(SearchKey:string)[] };\n";

// Fragments are not complete queries; each is checked as part of the file that contains it.
const FRAGMENTS = {
  "debug-tail.kql": "fragment, validated via debug-pipeline.kql (built by tests/build.sh from fixtures.kql + debug-tail.kql)",
};

const files = process.argv.slice(2);
if (files.length === 0) { console.error("Usage: node validate.js <file.kql> [more.kql ...]"); process.exit(2); }
let pass = 0, fail = 0, skip = 0;
for (const file of files) {
  const base = file.split("/").pop();
  if (FRAGMENTS[base]) { console.log(`SKIP  ${file}: ${FRAGMENTS[base]}`); skip++; continue; }
  const src = fs.readFileSync(file, "utf8");
  const usesStub = src.includes("_GetWatchlist(") && !/let\s+_GetWatchlist/.test(src);
  const text = (usesStub ? STUB : "") + src;
  const lineOffset = usesStub ? 1 : 0;
  const diags = K.KustoCode.ParseAndAnalyze(text, globals).GetDiagnostics();
  if (diags.Count === 0) { console.log(`OK    ${file}`); pass++; continue; }
  console.log(`FAIL  ${file}`);
  for (let i = 0; i < diags.Count; i++) {
    const d = diags.getItem(i);
    const line = text.slice(0, d.Start).split("\n").length - lineOffset;
    console.log(`      ${d.Severity}  line ${line}: ${d.Message}  [${text.substr(d.Start, Math.max(d.Length,1)).trim()}]`);
  }
  fail++;
}
console.log(`\n${pass} passed, ${fail} failed, ${skip} skipped as fragments (${files.length} files)`);
process.exit(fail ? 1 : 0);
