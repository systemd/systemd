/* SPDX-License-Identifier: LGPL-2.1-or-later */

/* Linker Script that gives the .note.gnu.build-id section a nice symbol name
   we can reference via "extern" */

/* Hidden, since each ELF object shall only ever see its own */
HIDDEN("_elf_note_build_id" = ADDR(.note.gnu.build-id)) ;

/* If no build ID is generated the symbol would point to unrelated data, hence refuse linking then. The
   configure check in meson.build relies on this, too. */
ASSERT(SIZEOF(.note.gnu.build-id) > 0, "ELF object has no GNU build ID") ;
