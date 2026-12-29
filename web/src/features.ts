const DAY = 86_400_000;
const days = (n: number) => `${n} ${n === 1 ? 'day' : 'days'}`;

/** How far a fix deadline is away, in days of 24 hours; '' without a deadline. */
export function dueLabel(dueAt: string | null, now: Date): string {
  if (!dueAt) return '';
  const left = new Date(dueAt).getTime() - now.getTime();
  if (left > 0) return left < DAY ? 'Due today' : `Due in ${days(Math.ceil(left / DAY))}`;
  return -left < DAY ? 'Overdue' : `${days(Math.floor(-left / DAY))} overdue`;
}
