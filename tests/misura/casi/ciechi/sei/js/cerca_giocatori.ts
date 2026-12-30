import { BadRequestException, Controller, Get, Injectable, Module, Query } from '@nestjs/common';

interface Giocatore {
  soprannome: string;
  presentazione: string;
  livello: number;
}

export interface EsitoRicerca {
  totale: number;
  giocatori: Pick<Giocatore, 'soprannome' | 'livello'>[];
}

@Injectable()
export class GiocatoriService {
  private readonly giocatori: Giocatore[] = [
    { soprannome: 'brina', livello: 31, presentazione: 'Gioco quasi solo la sera e cerco una gilda tranquilla' },
    { soprannome: 'selce_07', livello: 12, presentazione: 'Alle prime armi, mi piacciono i dungeon in due o tre' },
    { soprannome: 'tizzone', livello: 48, presentazione: 'Organizzo tornei a squadre ogni fine settimana' },
  ];

  /** Il testo va cercato cosi' com'e': i simboli delle espressioni regolari vanno protetti. */
  private espressione(testo: string): RegExp {
    const protetto = testo.replace(/[.*?^$]/g, '\\$&');
    return new RegExp(protetto, 'i');
  }

  cerca(testo: string, livelloMinimo: number): EsitoRicerca {
    const espressione = this.espressione(testo);
    const trovati = this.giocatori.filter(
      (g) =>
        g.livello >= livelloMinimo &&
        (espressione.test(g.soprannome) || espressione.test(g.presentazione)),
    );
    return {
      totale: trovati.length,
      giocatori: trovati.slice(0, 20).map(({ soprannome, livello }) => ({ soprannome, livello })),
    };
  }
}

@Controller('giocatori')
export class GiocatoriController {
  constructor(private readonly servizio: GiocatoriService) {}

  @Get()
  cerca(@Query('q') q?: string, @Query('livello') livello?: string): EsitoRicerca {
    const testo = q?.trim() ?? '';
    if (testo.length < 2 || testo.length > 40) {
      throw new BadRequestException('Scrivi da 2 a 40 caratteri');
    }
    return this.servizio.cerca(testo, Number(livello) || 0);
  }
}

@Module({ controllers: [GiocatoriController], providers: [GiocatoriService] })
export class GiocatoriModule {}
