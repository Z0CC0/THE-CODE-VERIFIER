import { Controller, Get, Injectable, Query } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';

const CAMPI = ['titolo', 'pubblicato_il', 'autore'];

@Injectable()
export class ArticoliService {
  constructor(@InjectDataSource() private readonly dataSource: DataSource) {}

  elenco(ordina: string, verso: string) {
    const campo = CAMPI.includes(ordina) ? ordina : 'pubblicato_il';
    const direzione = verso === 'asc' ? 'ASC' : 'DESC';
    return this.dataSource.query(
      `SELECT id, titolo, autore FROM articoli ORDER BY ${campo} ${direzione} LIMIT 50`,
    );
  }
}

@Controller('articoli')
export class ArticoliController {
  constructor(private readonly articoli: ArticoliService) {}

  @Get()
  lista(@Query('ordina') ordina: string, @Query('verso') verso: string) {
    return this.articoli.elenco(ordina, verso);
  }
}
