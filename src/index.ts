/**
 * Forge entry points. Function keys in manifest.yml point at these exports.
 */

export { onIssueEvent, workConsumer } from './events';
export { handler as resolver, issueContextStatus } from './resolvers';
export {
  tripwireGetSafeIssue,
  tripwireGetVerdict,
  tripwireListFlagged,
  tripwireReportSuspected,
  tripwireScanText,
} from './mcp';
