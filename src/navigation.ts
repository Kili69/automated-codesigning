export const rolePages = [
  { role: "Submitter", path: "/check-in", label: "Check-in" },
  { role: "Approver", path: "/approvals", label: "Approver" },
  { role: "Audit.Reader", path: "/audit", label: "Auditor" },
  { role: "Administrator", path: "/admin", label: "Administration" },
] as const;

export type CloudPage = typeof rolePages[number]["path"];
export type ApplicationRole = typeof rolePages[number]["role"];
