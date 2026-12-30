import { Body, Controller, Injectable, Post } from '@nestjs/common';

interface SaleRow {
  product: string;
  region: string;
  quantity: number;
  amount: number;
}

interface ReportRequest {
  title: string;
  filter: string;
  groupBy: keyof SaleRow;
}

type RowPredicate = (row: SaleRow) => boolean;

@Injectable()
export class ReportBuilderService {
  private readonly rows: SaleRow[] = [
    { product: 'Lamp', region: 'north', quantity: 12, amount: 480 },
    { product: 'Chair', region: 'south', quantity: 4, amount: 596 },
    { product: 'Lamp', region: 'south', quantity: 7, amount: 280 },
  ];

  private toPredicate(filter: string): RowPredicate {
    return new Function('row', `return Boolean(${filter});`) as RowPredicate;
  }

  build(request: ReportRequest): Record<string, number> {
    const predicate = this.toPredicate(request.filter);
    return this.rows.filter(predicate).reduce<Record<string, number>>((totals, row) => {
      const key = String(row[request.groupBy]);
      totals[key] = (totals[key] ?? 0) + row.amount;
      return totals;
    }, {});
  }
}

@Controller('reports')
export class ReportBuilderController {
  constructor(private readonly reports: ReportBuilderService) {}

  @Post('build')
  build(@Body() request: ReportRequest) {
    return { title: request.title, totals: this.reports.build(request) };
  }
}
