import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import {
  Controller,
  Injectable,
  InternalServerErrorException,
  Logger,
  Module,
  Param,
  ParseUUIDPipe,
  Post,
} from '@nestjs/common';

const esegui = promisify(exec);

interface Archivio {
  partita: string;
  sha256: string;
  byte: number;
}

@Injectable()
export class ArchivioService {
  private readonly logger = new Logger(ArchivioService.name);
  private readonly cartella = '/srv/partite';

  async comprimi(id: string): Promise<Archivio> {
    const file = `archivi/${id}.tar.gz`;
    const comando = [
      `tar -czf ${file} replay/${id}`,
      `sha256sum ${file}`,
      `stat -c %s ${file}`,
    ].join(' && ');
    try {
      const { stdout } = await esegui(comando, { cwd: this.cartella, timeout: 60_000 });
      const [impronta, dimensione] = stdout.trim().split('\n') as [string, string];
      return { partita: id, sha256: impronta.split(' ')[0]!, byte: Number(dimensione) };
    } catch {
      this.logger.warn(`Archivio non creato: ${id}`);
      throw new InternalServerErrorException('Archivio non creato');
    }
  }
}

@Controller('partite')
export class ArchivioController {
  constructor(private readonly archivio: ArchivioService) {}

  @Post(':id/archivio')
  crea(@Param('id', new ParseUUIDPipe({ version: '4' })) id: string): Promise<Archivio> {
    return this.archivio.comprimi(id);
  }
}

@Module({ controllers: [ArchivioController], providers: [ArchivioService] })
export class ArchivioModule {}
