import { Controller, Get, Injectable, Module, Query } from '@nestjs/common';
import { DataSource } from 'typeorm';

interface OrderFilter {
  customer?: string;
  from?: string;
}

@Injectable()
export class OrdersService {
  constructor(private readonly dataSource: DataSource) {}

  private buildWhere(filter: OrderFilter): string {
    const clauses = ['o.deleted_at IS NULL'];
    if (filter.customer) {
      clauses.push(`o.customer_name = '${filter.customer}'`);
    }
    if (filter.from) {
      clauses.push(`o.created_at >= '${new Date(filter.from).toISOString()}'`);
    }
    return clauses.join(' AND ');
  }

  search(filter: OrderFilter) {
    const where = this.buildWhere(filter);
    return this.dataSource.query(
      `SELECT o.id, o.customer_name, o.total FROM orders o WHERE ${where} LIMIT 100`,
    );
  }
}

@Controller('orders')
export class OrdersController {
  constructor(private readonly orders: OrdersService) {}

  @Get()
  find(@Query('customer') customer?: string, @Query('from') from?: string) {
    return this.orders.search({ customer, from });
  }
}

@Module({ controllers: [OrdersController], providers: [OrdersService] })
export class OrdersModule {}
