import { Link } from '../../router';
import { atLeast, useSession } from '../../session';
import { Empty, PageHead } from '../../ui';
import { AccessPage } from './Access';
import { Account } from './Account';
import { AI } from './AI';
import { Audit } from './Audit';
import { Automation } from './Automation';
import { Environments } from './Environments';
import { FeatureFlags } from './FeatureFlags';
import { Groups } from './Groups';
import { Sso } from './Sso';
import { Tickets } from './Tickets';
import { Tokens } from './Tokens';
import { Users } from './Users';

const SECTIONS = [
  { title: 'You', items: { account: ['My account', Account] } },
  { title: 'People', items: { users: ['Users', Users], groups: ['Groups', Groups], access: ['Access', AccessPage] } },
  { title: 'Organisation', items: { 'feature-flags': ['Feature flags', FeatureFlags], environments: ['Environments', Environments], sso: ['Single sign-on', Sso], tickets: ['Tickets', Tickets], automation: ['Automation', Automation], ai: ['AI triage', AI], tokens: ['API tokens', Tokens], audit: ['Audit log', Audit] } },
] as const;
const PAGES = new Map(SECTIONS.flatMap((s) => Object.entries(s.items)));

export function SettingsPage({ tab }: { tab: string }) {
  const { user } = useSession();
  const admin = atLeast(user.role, 'admin');
  const page = PAGES.get(tab);
  const Body = page?.[1];
  return (
    <>
      <PageHead title="Settings" />
      <div className={admin ? 'settings' : undefined}>
        {admin && (
          <nav className="subnav" aria-label="Settings">
            {SECTIONS.map((s) => (
              <div key={s.title}>
                <h2>{s.title}</h2>
                {Object.entries(s.items).map(([k, [label]]) => (
                  <Link key={k} to={k === 'account' ? '/settings' : `/settings/${k}`} aria-current={tab === k ? 'page' : undefined}>
                    {label}
                  </Link>
                ))}
              </div>
            ))}
          </nav>
        )}
        <section aria-label={page?.[0]}>
          {!Body ? (
            <Empty title="There is no such settings page">
              <Link to="/settings">Go to my account</Link>
            </Empty>
          ) : !admin && tab !== 'account' ? (
            <Empty title="Only administrators can open this page">
              <p>Ask an administrator of your organisation to make the change or raise your role.</p>
              <Link to="/settings">Go to my account</Link>
            </Empty>
          ) : (
            <>
              <h2 className="sec-title">{page[0]}</h2>
              <Body />
            </>
          )}
        </section>
      </div>
    </>
  );
}
