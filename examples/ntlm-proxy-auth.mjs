
import { createType1Message, createType3Message, parseType2Message } from '@node-ntlm/core';

const EXTENDED_SESSION_SECURITY = 0x00080000;

/**
 * A `proxyAuth` answering `407 NTLM` as `username` in `domain`. Pass `workstation` to name
 * the machine to the proxy; it is empty by default.
 */
export function ntlmAuth({ username, password, domain = '', workstation = '' }) {
  return {
    start() {
      let sent = 'nothing';
      return {
        async respond(challenges, sameConnection) {
          const ntlm = challenges.map((value) => /^NTLM(?:\s+(\S+))?\s*$/i.exec(value)).find(Boolean);
          if (!ntlm) return undefined;
          if (!ntlm[1]) {
            if (sent === 'type3') return undefined;
            sent = 'type1';
            return createType1Message({ domain, workstation });
          }
          if (sent !== 'type1' || !sameConnection) return undefined;
          const type2 = parseType2Message(`NTLM ${ntlm[1]}`);
          if (!(type2.negotiateFlags & EXTENDED_SESSION_SECURITY) || !type2.targetInfo) return undefined;
          sent = 'type3';
          return createType3Message(type2, { username, password, domain, workstation });
        },
      };
    },
  };
}
