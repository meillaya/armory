// Snapshot-backed guest memory for the Asyncify host.
//
// The kernel imports its memory (`env.memory`), so the host creates it with
// `Memory::new` and Wasmtime's `Config::with_host_memory` calls
// `SnapshotMemoryCreator`. Every guest memory is an `MmapMemory`: anonymous
// zero pages for a fresh boot, then remapped in place (`MAP_FIXED`, same base)
// to a memfd image of a snapshot for a restore. A prune of the mapping is
// copy-on-write, so every branch maps the same immutable image and only its
// dirty pages are private.
//
// Why the remap and not `init_from_image`: the kernel's memory is imported,
// and a restore needs the post-boot memory, not the module's initial data
// segments. The host instantiates normally (data segments into anonymous
// pages), then remaps the snapshot image over the same base before `kw_resume`.
// The guest's compiled memory base does not move.
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use wasmtime::{LinearMemory, MemoryCreator, MemoryImage, MemoryRequest};

/// A snapshot's guest memory in a memfd. The file is immutable after
/// construction; mappings are MAP_PRIVATE, so every branch's writes are CoW.
pub struct SnapshotImage {
	fd: OwnedFd,
	size: usize,
}

impl std::fmt::Debug for SnapshotImage {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("SnapshotImage").field("size", &self.size).finish()
	}
}

impl SnapshotImage {
	pub fn new(bytes: &[u8]) -> io::Result<Arc<Self>> {
		let name = CString::new("armory-snapshot").expect("static name");
		let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
		if fd < 0 {
			return Err(io::Error::last_os_error());
		}
		let fd = unsafe { OwnedFd::from_raw_fd(fd) };
		let size = bytes.len();
		if size == 0 {
			return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty snapshot image"));
		}
		let rc = unsafe { libc::ftruncate(fd.as_raw_fd(), size as libc::off_t) };
		if rc != 0 {
			return Err(io::Error::last_os_error());
		}
		let mut written = 0usize;
		while written < size {
			let chunk = &bytes[written..];
			let n = unsafe {
				libc::pwrite(
					fd.as_raw_fd(),
					chunk.as_ptr().cast(),
					chunk.len(),
					written as libc::off_t,
				)
			};
			if n < 0 {
				return Err(io::Error::last_os_error());
			}
			if n == 0 {
				return Err(io::Error::new(io::ErrorKind::WriteZero, "writing the snapshot image"));
			}
			written += n as usize;
		}
		Ok(Arc::new(Self { fd, size }))
	}

	pub fn size(&self) -> usize {
		self.size
	}

	fn fd(&self) -> RawFd {
		self.fd.as_raw_fd()
	}
}

/// A linear memory with a stable base. It starts anonymous and zero; a restore
/// remaps a snapshot image in place before the guest is resumed.
pub struct MmapMemory {
	base: *mut u8,
	size: usize,
	capacity: usize,
	image: Mutex<Option<Arc<SnapshotImage>>>,
	mapped: AtomicBool,
}

// The mapping is owned by this object; Wasmtime accesses it through
// `as_ptr`, and the host through Memory read/write. The raw pointer is never
// aliased by Rust code while the mutex guards remap.
unsafe impl Send for MmapMemory {}
unsafe impl Sync for MmapMemory {}

impl std::fmt::Debug for MmapMemory {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("MmapMemory")
			.field("size", &self.size)
			.field("capacity", &self.capacity)
			.field("snapshot", &self.mapped.load(Ordering::Relaxed))
			.finish()
	}
}

impl MmapMemory {
	pub fn new(size: usize) -> io::Result<Self> {
		if size == 0 {
			return Err(io::Error::new(io::ErrorKind::InvalidInput, "zero-sized guest memory"));
		}
		let ptr = unsafe {
			libc::mmap(
				ptr::null_mut(),
				size,
				libc::PROT_READ | libc::PROT_WRITE,
				libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
				-1,
				0,
			)
		};
		if ptr == libc::MAP_FAILED {
			return Err(io::Error::last_os_error());
		}
		Ok(Self {
			base: ptr.cast(),
			size,
			capacity: size,
			image: Mutex::new(None),
			mapped: AtomicBool::new(false),
		})
	}

	/// Replace the anonymous mapping with the snapshot image at the same base.
	/// Must be called after instantiation (the data segments are discarded) and
	/// before the guest runs.
	pub fn remap(&self, image: &Arc<SnapshotImage>) -> io::Result<()> {
		if image.size() < self.size {
			return Err(io::Error::new(
				io::ErrorKind::InvalidInput,
				format!("snapshot image {} < memory {}", image.size(), self.size),
			));
		}
		let ptr = unsafe {
			libc::mmap(
				self.base.cast(),
				self.size,
				libc::PROT_READ | libc::PROT_WRITE,
				libc::MAP_PRIVATE | libc::MAP_FIXED,
				image.fd(),
				0,
			)
		};
		if ptr == libc::MAP_FAILED {
			return Err(io::Error::last_os_error());
		}
		if ptr.cast::<u8>() != self.base {
			return Err(io::Error::other("snapshot remap moved the guest memory base"));
		}
		*self.image.lock().expect("snapshot image lock") = Some(image.clone());
		self.mapped.store(true, Ordering::Release);
		Ok(())
	}

	pub fn is_snapshot(&self) -> bool {
		self.mapped.load(Ordering::Acquire)
	}
}

impl Drop for MmapMemory {
	fn drop(&mut self) {
		unsafe {
			libc::munmap(self.base.cast(), self.size.max(self.capacity));
		}
	}
}

unsafe impl LinearMemory for MmapMemory {
	fn byte_size(&self) -> usize {
		self.size
	}

	fn byte_capacity(&self) -> usize {
		self.capacity
	}

	fn grow_to(&mut self, new_size: usize) -> wasmtime::Result<()> {
		if new_size > self.capacity {
			return Err(wasmtime::Error::msg(format!(
				"guest memory cannot grow from {} to {new_size} bytes (fixed snapshot memory)",
				self.capacity
			)));
		}
		self.size = new_size;
		Ok(())
	}

	fn as_ptr(&self) -> *mut u8 {
		self.base
	}

	fn init_from_image(&mut self, image: &MemoryImage) -> wasmtime::Result<bool> {
		// The restore remaps the snapshot after instantiation, so the data
		// segments are copied here and then discarded with the mapping. A
		// fresh boot keeps them.
		let _ = image;
		Ok(false)
	}
}

/// The MemoryCreator installed on the Engine: every host Memory (the kernel's
/// imported env.memory) is an MmapMemory with a stable base.
#[derive(Debug, Default)]
pub struct SnapshotMemoryCreator;

unsafe impl MemoryCreator for SnapshotMemoryCreator {
	fn new_memory(&self, request: &MemoryRequest<'_>) -> wasmtime::Result<Box<dyn LinearMemory>> {
		let size = request.minimum();
		let memory = MmapMemory::new(size)
			.map_err(|error| wasmtime::Error::msg(format!("guest memory: {error}")))?;
		Ok(Box::new(memory))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn anonymous_memory_is_zero_and_fixed() {
		let mut memory = MmapMemory::new(1 << 20).unwrap();
		assert!(!memory.is_snapshot());
		assert_eq!(memory.byte_size(), 1 << 20);
		let data = unsafe { std::slice::from_raw_parts(memory.as_ptr(), 1 << 20) };
		assert!(data.iter().all(|byte| *byte == 0));
		assert!(memory.grow_to(2 << 20).is_err());
	}

	#[test]
	fn remap_replaces_the_mapping_at_the_same_base() {
		let mut memory = MmapMemory::new(1 << 16).unwrap();
		let base = memory.as_ptr();
		let image = SnapshotImage::new(&vec![0x5a; 1 << 16]).unwrap();
		memory.remap(&image).unwrap();
		assert_eq!(memory.as_ptr(), base);
		assert!(memory.is_snapshot());
		let data = unsafe { std::slice::from_raw_parts(memory.as_ptr(), 1 << 16) };
		assert!(data.iter().all(|byte| *byte == 0x5a));
	}
}
