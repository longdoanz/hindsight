"use client";

/**
 * The signed-in user's account under Google SSO: their banks and roles, and personal
 * API keys for agents that cannot do OAuth (hooks, SDK scripts). MCP clients need no
 * key — they sign in with Google themselves — so the page shows that command too.
 *
 * Fork-only page (google-sso-acl), so its strings are inline rather than in the
 * upstream message catalogs: keeping it out of shared files keeps upgrades clean.
 */
import { FormEvent, useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import { Copy, KeyRound, Trash2 } from "lucide-react";

import { BankSelector } from "@/components/bank-selector";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { withBasePath } from "@/lib/base-path";

interface Grant {
  bank_id: string;
  principal: string;
  role: "reader" | "writer" | "owner";
}

interface Me {
  email: string;
  is_admin: boolean;
  public_url: string;
  personal_bank_id: string;
  grants: Grant[];
}

interface ApiKey {
  id: string;
  name: string | null;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(withBasePath(`/api/sso/${path}`), {
    ...init,
    headers: init?.body ? { "Content-Type": "application/json" } : undefined,
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(body?.detail || body?.error || `Request failed (${response.status})`);
  }
  return response.status === 204 ? (undefined as T) : ((await response.json()) as T);
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

function copy(text: string) {
  navigator.clipboard.writeText(text).then(
    () => toast.success("Copied"),
    () => toast.error("Copy failed")
  );
}

export default function AccountPage() {
  const [me, setMe] = useState<Me | null>(null);
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [name, setName] = useState("");
  const [ttlDays, setTtlDays] = useState("");
  const [newKey, setNewKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [profile, keyList] = await Promise.all([
        call<Me>("me"),
        call<{ items: ApiKey[] }>("me/api-keys"),
      ]);
      setMe(profile);
      setKeys(keyList.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function createKey(event: FormEvent) {
    event.preventDefault();
    try {
      const created = await call<ApiKey & { key: string }>("me/api-keys", {
        method: "POST",
        body: JSON.stringify({ name, ttl_days: ttlDays ? Number(ttlDays) : null }),
      });
      setNewKey(created.key);
      setName("");
      setTtlDays("");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  }

  async function revokeKey(id: string) {
    try {
      await call(`me/api-keys/${id}`, { method: "DELETE" });
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  }

  const mcpCommand = me
    ? `claude mcp add --transport http hindsight ${me.public_url}/mcp/${me.personal_bank_id}/`
    : "";

  return (
    <div className="min-h-dvh bg-background flex flex-col">
      <BankSelector />
      <main className="flex-1 w-full max-w-4xl mx-auto p-4 sm:p-6 space-y-6">
        {error && <p className="text-destructive text-sm">{error}</p>}

        <Card>
          <CardHeader>
            <CardTitle>Account</CardTitle>
            <CardDescription>
              {me ? (
                <>
                  Signed in as <span className="font-medium text-foreground">{me.email}</span>
                  {me.is_admin && " · admin"}
                </>
              ) : (
                "Loading…"
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-sm text-muted-foreground">
              Connect an MCP client (Claude Code, Codex, Cursor…) to your personal bank. It opens a
              browser to sign in with Google the first time and refreshes its token on its own — no
              API key needed.
            </p>
            {me && (
              <div className="flex items-center gap-2 min-w-0">
                <code className="flex-1 min-w-0 overflow-x-auto whitespace-nowrap rounded bg-muted px-3 py-2 text-xs">
                  {mcpCommand}
                </code>
                <Button
                  variant="ghost"
                  size="icon"
                  className="shrink-0"
                  onClick={() => copy(mcpCommand)}
                >
                  <Copy className="h-4 w-4" />
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Banks</CardTitle>
            <CardDescription>
              Banks you can reach and your role: reader (recall, reflect, read), writer (also retain
              and edit), owner (also settings, deletion and sharing).
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Bank</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Via</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {me?.grants.map((grant) => (
                  <TableRow key={`${grant.bank_id}:${grant.principal}`}>
                    <TableCell className="font-mono text-xs">{grant.bank_id}</TableCell>
                    <TableCell>{grant.role}</TableCell>
                    <TableCell>{grant.principal === "*" ? "everyone" : "you"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="h-5 w-5" /> API keys
            </CardTitle>
            <CardDescription>
              For tools that send a fixed bearer token (hooks, SDK scripts). A key acts as you, with
              your roles.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={createKey} className="flex flex-col sm:flex-row gap-2">
              <Input
                placeholder="Name, e.g. laptop claude code"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
                maxLength={100}
                className="min-w-0"
              />
              <Input
                placeholder="Expires in days (optional)"
                value={ttlDays}
                onChange={(e) => setTtlDays(e.target.value.replace(/\D/g, ""))}
                inputMode="numeric"
                className="sm:w-56"
              />
              <Button type="submit" className="shrink-0">
                Create key
              </Button>
            </form>

            {newKey && (
              <div className="rounded border border-primary/40 bg-primary/5 p-3 space-y-2">
                <p className="text-sm">Copy this key now — it will not be shown again.</p>
                <div className="flex items-center gap-2 min-w-0">
                  <code className="flex-1 min-w-0 overflow-x-auto whitespace-nowrap text-xs">
                    {newKey}
                  </code>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="shrink-0"
                    onClick={() => copy(newKey)}
                  >
                    <Copy className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            )}

            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead>Last used</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {keys.map((key) => (
                  <TableRow key={key.id}>
                    <TableCell>{key.name}</TableCell>
                    <TableCell>{formatDate(key.created_at)}</TableCell>
                    <TableCell>{formatDate(key.last_used_at)}</TableCell>
                    <TableCell>{formatDate(key.expires_at)}</TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="ghost"
                        size="icon"
                        title="Revoke"
                        onClick={() => revokeKey(key.id)}
                      >
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </main>
    </div>
  );
}
