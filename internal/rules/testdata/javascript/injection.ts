import { Controller, Get, Query, Body } from '@nestjs/common';
import type { Request, Response } from 'express';

@Controller('users')
export class UsersController {
  @Get()
  async list(@Query('name') name: string, @Query('page') page: number) {
    // ruleid: wdr-js-sql-injection
    await this.db.query(`SELECT * FROM users WHERE name = '${name}'`);
    // ok: wdr-js-sql-injection
    await this.db.query(`SELECT * FROM users LIMIT 10 OFFSET ${page}`);
    // ok: wdr-js-sql-injection
    return this.db.query('SELECT * FROM users WHERE name = $1', [name]);
  }
}

export const proxy = async (req: Request, res: Response): Promise<void> => {
  const { url } = req.query as { url: string };
  // ruleid: wdr-js-ssrf
  await fetch(url);
  // ruleid: wdr-js-open-redirect
  res.redirect(url as string);
};

export async function GET(request: NextRequest) {
  // ruleid: wdr-js-ssrf
  return fetch(request.nextUrl.searchParams.get('u')!);
}
