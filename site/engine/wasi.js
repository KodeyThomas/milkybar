const OK = 0;
const BAD_DESCRIPTOR = 8;
const EXISTS = 20;
const INVALID = 28;
const IS_DIRECTORY = 31;
const NO_ENTRY = 44;
const NOT_IMPLEMENTED = 52;
const NOT_DIRECTORY = 54;
const NOT_EMPTY = 55;

const DIRECTORY = 3;
const REGULAR_FILE = 4;

const CREATE = 1;
const ONLY_DIRECTORY = 2;
const EXCLUSIVE = 4;
const TRUNCATE = 8;
const APPEND = 1;

const ROOT_DESCRIPTOR = 3;
const ALL_RIGHTS = 0xffff_ffff_ffff_ffffn;
const RANDOM_CHUNK = 65_536;
const OUTPUT_LIMIT = 16 << 20;

class Exit {
  constructor(code) {
    this.code = code;
  }
}

class Flood {}

class Failure {
  constructor(errno) {
    this.errno = errno;
  }
}

class File {
  type = REGULAR_FILE;

  constructor(bytes, isWritten) {
    this.bytes = bytes;
    this.size = bytes.length;
    this.isWritten = isWritten;
  }

  write(chunk, at) {
    const end = at + chunk.length;
    if (end > this.bytes.length) {
      const grown = new Uint8Array(Math.max(end, 2 * this.bytes.length));
      grown.set(this.bytes.subarray(0, this.size));
      this.bytes = grown;
    }
    this.bytes.set(chunk, at);
    this.size = Math.max(this.size, end);
    this.isWritten = true;
  }

  truncate() {
    this.bytes = new Uint8Array(0);
    this.size = 0;
    this.isWritten = true;
  }

  content() {
    return this.bytes.slice(0, this.size);
  }
}

class Folder {
  type = DIRECTORY;
  size = 0;
  entries = new Map();
}

function bytesOf(content) {
  return typeof content === 'string' ? new TextEncoder().encode(content) : Uint8Array.from(content);
}

function folderOf(files) {
  const root = new Folder();
  for (const [path, content] of files) {
    const names = path.split('/');
    if (names.some((name) => name === '' || name === '.' || name === '..')) {
      throw new TypeError(`\`${path}\` is not a relative path such as lib/a.mb`);
    }
    const last = names.pop();
    let folder = root;
    for (const name of names) {
      if (!folder.entries.has(name)) folder.entries.set(name, new Folder());
      folder = folder.entries.get(name);
      if (!(folder instanceof Folder)) throw new TypeError(`\`${path}\` is inside a file`);
    }
    if (folder.entries.has(last)) throw new TypeError(`\`${path}\` is given twice`);
    folder.entries.set(last, new File(bytesOf(content), false));
  }
  return root;
}

function* everyFile(folder, prefix = '') {
  for (const [name, node] of folder.entries) {
    if (node instanceof Folder) yield* everyFile(node, `${prefix}${name}/`);
    else yield [prefix + name, node];
  }
}

/** Follows `path` from the last of `folders`, each of which is in the one before it. */
function resolve(folders, path) {
  const trail = [...folders];
  const names = path.split('/').filter((name) => name !== '' && name !== '.');
  const found = () => ({ trail, node: trail.at(-1), parent: null, name: null });
  let at = found();
  names.forEach((name, index) => {
    const parent = trail.at(-1);
    if (!(parent instanceof Folder)) throw new Failure(NOT_DIRECTORY);
    if (name === '..') {
      if (trail.length === 1) throw new Failure(NO_ENTRY);
      trail.pop();
      at = found();
      return;
    }
    const node = parent.entries.get(name) ?? null;
    if (!node && index < names.length - 1) throw new Failure(NO_ENTRY);
    if (node) trail.push(node);
    at = { trail, node, parent, name };
  });
  return at;
}

/**
 * Runs the program of `module` once, in a new instance. `write(stream, bytes)` takes what it
 * prints, where `stream` is `stdout` or `stderr`. Gives `end`, which is `exited`, `crashed` or
 * `flooded`, its exit `code` or null, the `fault` of a crash, and the `files` that it wrote.
 */
export function run(module, { args, files = [], stdin = '', write }) {
  const root = folderOf(files);
  const input = new File(bytesOf(stdin), false);
  const given = new Map(everyFile(root));
  const inodes = new Map();
  const descriptors = new Map([
    [0, { node: input, at: 0 }],
    [1, { stream: 'stdout' }],
    [2, { stream: 'stderr' }],
    [ROOT_DESCRIPTOR, { node: root, trail: [root], at: 0 }],
  ]);
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  let memory;
  let printed = 0;
  let nextDescriptor = ROOT_DESCRIPTOR + 1;

  const view = () => new DataView(memory.buffer);
  const slice = (at, length) => new Uint8Array(memory.buffer, at, length);
  const text = (at, length) => decoder.decode(slice(at, length));
  const setU32 = (at, value) => view().setUint32(at, value, true);
  const setU64 = (at, value) => view().setBigUint64(at, BigInt(value), true);

  const opened = (fd) => {
    const descriptor = descriptors.get(fd);
    if (!descriptor) throw new Failure(BAD_DESCRIPTOR);
    return descriptor;
  };
  const folderAt = (fd) => {
    const { trail, node } = opened(fd);
    if (!(node instanceof Folder)) throw new Failure(NOT_DIRECTORY);
    return trail;
  };
  const existing = (fd, at, length) => {
    const found = resolve(folderAt(fd), text(at, length));
    if (!found.node) throw new Failure(NO_ENTRY);
    return found;
  };
  const inode = (node) => {
    if (!inodes.has(node)) inodes.set(node, inodes.size + 1);
    return inodes.get(node);
  };
  const vectors = (at, count) =>
    Array.from({ length: count }, (_, index) => {
      const entry = at + 8 * index;
      return slice(view().getUint32(entry, true), view().getUint32(entry + 4, true));
    });

  const putStrings = (strings, pointers, buffer) => {
    let at = buffer;
    strings.forEach((string, index) => {
      const bytes = encoder.encode(`${string}\0`);
      setU32(pointers + 4 * index, at);
      slice(at, bytes.length).set(bytes);
      at += bytes.length;
    });
  };
  const putSizes = (strings, countAt, sizeAt) => {
    setU32(countAt, strings.length);
    setU32(sizeAt, encoder.encode(strings.map((string) => `${string}\0`).join('')).length);
  };
  const putStatus = (node, at) => {
    slice(at, 64).fill(0);
    if (!node) return;
    setU64(at + 8, inode(node));
    view().setUint8(at + 16, node.type);
    setU64(at + 24, 1);
    setU64(at + 32, node.size);
  };

  const system = {
    args_get: (pointers, buffer) => putStrings(['milkybar', ...args], pointers, buffer),
    args_sizes_get: (count, size) => putSizes(['milkybar', ...args], count, size),
    environ_get: (pointers, buffer) => putStrings([], pointers, buffer),
    environ_sizes_get: (count, size) => putSizes([], count, size),
    clock_time_get(clock, precision, at) {
      const milliseconds = clock === 0 ? Date.now() : performance.now();
      setU64(at, Math.round(milliseconds * 1e6));
    },
    random_get(at, length) {
      for (let done = 0; done < length; done += RANDOM_CHUNK) {
        crypto.getRandomValues(slice(at + done, Math.min(RANDOM_CHUNK, length - done)));
      }
    },
    sched_yield: () => {},
    proc_exit(code) {
      throw new Exit(code);
    },

    fd_close(fd) {
      opened(fd);
      descriptors.delete(fd);
    },
    fd_fdstat_get(fd, at) {
      const { node, appends } = opened(fd);
      slice(at, 24).fill(0);
      view().setUint8(at, node && node !== input ? node.type : 0);
      view().setUint16(at + 2, appends ? APPEND : 0, true);
      setU64(at + 8, ALL_RIGHTS);
      setU64(at + 16, ALL_RIGHTS);
    },
    fd_filestat_get: (fd, at) => putStatus(opened(fd).node, at),
    fd_prestat_get(fd, at) {
      if (fd !== ROOT_DESCRIPTOR) return BAD_DESCRIPTOR;
      setU32(at, 0);
      setU32(at + 4, 1);
      return OK;
    },
    fd_prestat_dir_name(fd, at) {
      if (fd !== ROOT_DESCRIPTOR) return BAD_DESCRIPTOR;
      slice(at, 1).set(encoder.encode('/'));
      return OK;
    },
    fd_read(fd, buffers, count, readAt) {
      const descriptor = opened(fd);
      const { node } = descriptor;
      if (!node) return BAD_DESCRIPTOR;
      if (node instanceof Folder) return IS_DIRECTORY;
      let read = 0;
      for (const buffer of vectors(buffers, count)) {
        const part = node.bytes.subarray(
          descriptor.at,
          Math.min(node.size, descriptor.at + buffer.length),
        );
        buffer.set(part);
        descriptor.at += part.length;
        read += part.length;
      }
      setU32(readAt, read);
      return OK;
    },
    fd_write(fd, buffers, count, writtenAt) {
      const descriptor = opened(fd);
      if (descriptor.node instanceof Folder) return IS_DIRECTORY;
      if (descriptor.node === input) return BAD_DESCRIPTOR;
      let written = 0;
      for (const buffer of vectors(buffers, count)) {
        written += buffer.length;
        if (descriptor.stream) {
          printed += buffer.length;
          if (printed > OUTPUT_LIMIT) throw new Flood();
          if (buffer.length) write(descriptor.stream, buffer.slice());
        } else {
          const at = descriptor.appends ? descriptor.node.size : descriptor.at;
          descriptor.node.write(buffer, at);
          descriptor.at = at + buffer.length;
        }
      }
      setU32(writtenAt, written);
      return OK;
    },
    fd_readdir(fd, buffer, length, cookie, usedAt) {
      const folder = folderAt(fd).at(-1);
      const entries = [['.', folder], ['..', folder], ...folder.entries];
      const out = slice(buffer, length);
      let used = 0;
      for (let index = Number(cookie); index < entries.length && used < length; index++) {
        const [name, node] = entries[index];
        const encoded = encoder.encode(name);
        const record = new Uint8Array(24 + encoded.length);
        const header = new DataView(record.buffer);
        header.setBigUint64(0, BigInt(index + 1), true);
        header.setBigUint64(8, BigInt(inode(node)), true);
        header.setUint32(16, encoded.length, true);
        header.setUint8(20, node.type);
        record.set(encoded, 24);
        out.set(record.subarray(0, length - used), used);
        used += Math.min(record.length, length - used);
      }
      setU32(usedAt, used);
    },

    path_open(fd, follow, at, length, how, rights, inherited, flags, openedAt) {
      const found = resolve(folderAt(fd), text(at, length));
      let { node } = found;
      if (node && how & EXCLUSIVE) return EXISTS;
      if (node && how & ONLY_DIRECTORY && !(node instanceof Folder)) return NOT_DIRECTORY;
      if (node instanceof Folder && how & (CREATE | TRUNCATE)) return IS_DIRECTORY;
      if (!node) {
        if (!(how & CREATE)) return NO_ENTRY;
        node = new File(new Uint8Array(0), true);
        found.parent.entries.set(found.name, node);
      } else if (how & TRUNCATE) {
        node.truncate();
      }
      descriptors.set(nextDescriptor, {
        node,
        trail: found.trail,
        at: 0,
        appends: (flags & APPEND) !== 0,
      });
      setU32(openedAt, nextDescriptor);
      nextDescriptor += 1;
      return OK;
    },
    path_filestat_get(fd, flags, at, length, statusAt) {
      putStatus(existing(fd, at, length).node, statusAt);
    },
    path_readlink(fd, at, length) {
      existing(fd, at, length);
      return INVALID;
    },
    path_create_directory(fd, at, length) {
      const { node, parent, name } = resolve(folderAt(fd), text(at, length));
      if (node) return EXISTS;
      parent.entries.set(name, new Folder());
      return OK;
    },
    path_remove_directory(fd, at, length) {
      const { node, parent, name } = existing(fd, at, length);
      if (!(node instanceof Folder)) return NOT_DIRECTORY;
      if (node.entries.size) return NOT_EMPTY;
      if (!parent) return INVALID;
      parent.entries.delete(name);
      return OK;
    },
    path_unlink_file(fd, at, length) {
      const { node, parent, name } = existing(fd, at, length);
      if (node instanceof Folder) return IS_DIRECTORY;
      parent.entries.delete(name);
      return OK;
    },
    path_rename(fromFd, fromAt, fromLength, toFd, toAt, toLength) {
      const from = existing(fromFd, fromAt, fromLength);
      const to = resolve(folderAt(toFd), text(toAt, toLength));
      if (!from.parent || !to.parent) return INVALID;
      if (from.node === to.node) return OK;
      if (from.node instanceof Folder) {
        if (to.trail.includes(from.node)) return INVALID;
        if (to.node && !(to.node instanceof Folder)) return NOT_DIRECTORY;
        if (to.node?.entries.size) return NOT_EMPTY;
      } else if (to.node instanceof Folder) {
        return IS_DIRECTORY;
      }
      from.parent.entries.delete(from.name);
      to.parent.entries.set(to.name, from.node);
      return OK;
    },
  };

  const call =
    (work) =>
    (...values) => {
      try {
        return work(...values) ?? OK;
      } catch (thrown) {
        if (thrown instanceof Failure) return thrown.errno;
        throw thrown;
      }
    };
  const imports = {};
  for (const { module: space, name } of WebAssembly.Module.imports(module)) {
    imports[space] ??= {};
    imports[space][name] = system[name] ? call(system[name]) : () => NOT_IMPLEMENTED;
  }

  const ended = { end: 'exited', code: 0, fault: null };
  try {
    const { exports } = new WebAssembly.Instance(module, imports);
    memory = exports.memory;
    exports._start();
  } catch (thrown) {
    if (thrown instanceof Exit) ended.code = thrown.code;
    else if (thrown instanceof Flood) Object.assign(ended, { end: 'flooded', code: null });
    else if (thrown instanceof WebAssembly.RuntimeError || thrown instanceof RangeError)
      Object.assign(ended, { end: 'crashed', code: null, fault: thrown.message });
    else throw thrown;
  }
  const written = Array.from(everyFile(root))
    .filter(([path, node]) => node.isWritten || given.get(path) !== node)
    .map(([path, node]) => [path, node.content()]);
  return { ...ended, files: written };
}
