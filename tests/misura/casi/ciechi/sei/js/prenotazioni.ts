import { Controller, Get, Injectable, Param, ParseIntPipe, Query } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Column, Entity, PrimaryGeneratedColumn, Repository } from 'typeorm';

@Entity('prenotazioni')
export class Prenotazione {
  @PrimaryGeneratedColumn()
  id!: number;

  @Column()
  museoId!: number;

  @Column()
  scuola!: string;

  @Column({ type: 'date' })
  giorno!: string;

  @Column({ type: 'int' })
  partecipanti!: number;
}

interface FiltroPrenotazioni {
  scuola?: string;
  dal?: string;
}

@Injectable()
export class PrenotazioniService {
  constructor(
    @InjectRepository(Prenotazione)
    private readonly prenotazioni: Repository<Prenotazione>,
  ) {}

  elenco(museoId: number, filtro: FiltroPrenotazioni): Promise<Prenotazione[]> {
    const query = this.prenotazioni
      .createQueryBuilder('p')
      .where('p.museoId = :museoId', { museoId });
    if (filtro.scuola) {
      query.andWhere(`p.scuola LIKE '%${filtro.scuola}%'`);
    }
    if (filtro.dal) {
      query.andWhere('p.giorno >= :dal', { dal: filtro.dal });
    }
    return query.orderBy('p.giorno', 'ASC').take(100).getMany();
  }
}

@Controller('musei/:museoId/prenotazioni')
export class PrenotazioniController {
  constructor(private readonly servizio: PrenotazioniService) {}

  @Get()
  elenco(
    @Param('museoId', ParseIntPipe) museoId: number,
    @Query() filtro: FiltroPrenotazioni,
  ): Promise<Prenotazione[]> {
    return this.servizio.elenco(museoId, filtro);
  }
}
