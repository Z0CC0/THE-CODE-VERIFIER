import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Controller, Get, Module, Query, ValidationPipe } from '@nestjs/common';
import { IsIn, IsString, Matches, MaxLength } from 'class-validator';

const run = promisify(execFile);

export class LookupDto {
  @IsString()
  @MaxLength(253)
  @Matches(/^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$/)
  domain!: string;

  @IsIn(['A', 'AAAA', 'MX', 'TXT'])
  record: string = 'A';
}

@Controller('dns')
export class DnsController {
  @Get()
  async lookup(
    @Query(new ValidationPipe({ transform: true, whitelist: true })) query: LookupDto,
  ) {
    const { stdout } = await run('dig', ['+short', query.domain, query.record], {
      timeout: 10_000,
    });
    return {
      domain: query.domain,
      record: query.record,
      answers: stdout.split('\n').filter(Boolean),
    };
  }
}

@Module({ controllers: [DnsController] })
export class DnsModule {}
