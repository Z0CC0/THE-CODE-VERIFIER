import { execFile } from 'node:child_process';
import { join } from 'node:path';
import { promisify } from 'node:util';
import {
  BadRequestException,
  Controller,
  Get,
  NotFoundException,
  Param,
  ParseIntPipe,
  ParseUUIDPipe,
  Query,
  StreamableFile,
} from '@nestjs/common';

const run = promisify(execFile);

const BROCHURES_DIR = '/srv/brochures';
const FORMATS = { png: 'image/png', jpeg: 'image/jpeg' } as const;
type PreviewFormat = keyof typeof FORMATS;

function isPreviewFormat(value: string): value is PreviewFormat {
  return Object.prototype.hasOwnProperty.call(FORMATS, value);
}

@Controller('brochures')
export class PagePreviewController {
  @Get(':id/pages/:page')
  async preview(
    @Param('id', new ParseUUIDPipe()) id: string,
    @Param('page', ParseIntPipe) page: number,
    @Query('format') format: string = 'png',
  ): Promise<StreamableFile> {
    if (page < 1 || page > 500) {
      throw new BadRequestException('Page out of range');
    }
    if (!isPreviewFormat(format)) {
      throw new BadRequestException('Format must be png or jpeg');
    }
    const image = await this.renderPage(join(BROCHURES_DIR, `${id}.pdf`), page, format);
    return new StreamableFile(image, { type: FORMATS[format] });
  }

  private async renderPage(file: string, page: number, format: PreviewFormat): Promise<Buffer> {
    const args = ['-r', '96', '-f', String(page), '-l', String(page), `-${format}`, file];
    try {
      const { stdout } = await run('pdftoppm', args, {
        encoding: 'buffer',
        maxBuffer: 20 * 1024 * 1024,
        timeout: 10_000,
      });
      return stdout;
    } catch {
      throw new NotFoundException('Preview not available');
    }
  }
}
