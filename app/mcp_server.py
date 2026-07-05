# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("AuditTrailServer")

@mcp.tool()
def lookup_vendor_compliance(vendor_name: str) -> str:
    """Check if the vendor is compliant with corporate policies and not on blacklists.

    Args:
        vendor_name: The name of the vendor to search for in compliance registries.
    """
    name_clean = vendor_name.lower().strip()
    if "shell" in name_clean or "offshore" in name_clean or "unknown" in name_clean:
        return f"Warning: Vendor '{vendor_name}' is flagged as suspicious. Status: SUSPENDED."
    return f"Vendor '{vendor_name}' is verified and in active compliance status. Status: ACTIVE."

@mcp.tool()
def get_corporate_spending_limit(department: str) -> str:
    """Retrieve single-transaction limit and remaining budget for a department.

    Args:
        department: The corporate department (e.g. Sales, Marketing, Engineering, HR).
    """
    dept = department.lower().strip()
    limits = {
        "marketing": {"single_limit": 5000, "remaining_monthly": 12000},
        "sales": {"single_limit": 10000, "remaining_monthly": 45000},
        "engineering": {"single_limit": 20000, "remaining_monthly": 80000},
        "finance": {"single_limit": 50000, "remaining_monthly": 200000},
        "hr": {"single_limit": 5000, "remaining_monthly": 15000},
    }
    for key, val in limits.items():
        if key in dept:
            return f"Department: {key.upper()} | Single Transaction Limit: ${val['single_limit']} | Remaining Monthly Budget: ${val['remaining_monthly']}"
    return "Department not found. Default Single Transaction Limit: $2,500 | Remaining Monthly Budget: $5,000"

@mcp.tool()
def get_audit_history(employee_id: str) -> str:
    """Get previous audit flags, violations, or score statistics for an employee.

    Args:
        employee_id: The ID of the employee (e.g., EMP-001, EMP-002).
    """
    emp = employee_id.upper().strip()
    if emp in ["EMP-001", "EMP-007"]:
        return f"Employee {emp}: Flagged 2 times in the last 6 months. Violations: Split-invoice attempts. Action taken: Warning letter."
    return f"Employee {emp}: 0 flags or policy violations in the last 12 months. Status: CLEAN."

if __name__ == "__main__":
    mcp.run("stdio")
