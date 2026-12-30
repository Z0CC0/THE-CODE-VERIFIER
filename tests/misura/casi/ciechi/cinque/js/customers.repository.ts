import { Controller, Get, Injectable, Query } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Column, Entity, PrimaryGeneratedColumn, Repository } from 'typeorm';

@Entity('customers')
export class Customer {
  @PrimaryGeneratedColumn()
  id!: number;

  @Column()
  name!: string;

  @Column()
  city!: string;

  @Column({ default: true })
  active!: boolean;
}

@Injectable()
export class CustomersService {
  constructor(
    @InjectRepository(Customer)
    private readonly customers: Repository<Customer>,
  ) {}

  private quote(value: string): string {
    return `'${value.replace(/'/g, "\\'")}'`;
  }

  async search(term: string, city?: string): Promise<Customer[]> {
    const query = this.customers
      .createQueryBuilder('customer')
      .where('customer.active = :active', { active: true })
      .andWhere(`customer.name LIKE ${this.quote(`%${term}%`)}`);
    if (city) {
      query.andWhere('customer.city = :city', { city });
    }
    return query.orderBy('customer.name', 'ASC').take(50).getMany();
  }
}

@Controller('customers')
export class CustomersController {
  constructor(private readonly service: CustomersService) {}

  @Get()
  search(@Query('q') q: string, @Query('city') city?: string): Promise<Customer[]> {
    return this.service.search(q.trim(), city);
  }
}
