use std::collections::HashMap;
use std::rc::Rc;

use x86rc_emu::SharedMemory;

use crate::error::{error, Result};
use crate::pe::{align_up, Pe};
use crate::windows::{basename, PAGE_SIZE, REGION_ALIGNMENT};

pub const PAGEFILE_SECTION_NAME: &str = "[pagefile]";
pub const VIEW_LIMIT: u64 = 512 * 1024 * 1024;

const FIRST_HANDLE: u64 = 0x2000;
const IMAGE_SECTION_ATTRIBUTE: u64 = 0x100_0000;

#[derive(Clone)]
pub struct FileHandle {
    pub name: Rc<str>,
    pub data: Rc<Vec<u8>>,
    pub position: u64,
    pub access: u32,
    pub mode: u32,
}

pub enum Handle {
    File(FileHandle),
    Section {
        name: String,
        data: Rc<Vec<u8>>,
        image: bool,
    },
    Pagefile {
        backing: SharedMemory,
        size: u64,
        protection: u32,
        attributes: u32,
    },
    DebugObject,
    Thread,
}

pub struct View {
    pub base: u64,
    pub size: u64,
    pub name: String,
    pub image: bool,
}

pub struct FileModel {
    files: HashMap<Rc<str>, Rc<Vec<u8>>>,
    pub handles: HashMap<u64, Handle>,
    next_handle: u64,
    next_view: u64,
    views: Vec<View>,
}

fn file_name(path: &str) -> String {
    return basename(path).to_lowercase();
}

impl FileModel {
    pub fn new(next_view: u64) -> FileModel {
        return FileModel {
            files: HashMap::new(),
            handles: HashMap::new(),
            next_handle: FIRST_HANDLE,
            next_view,
            views: Vec::new(),
        };
    }

    pub fn add_file(&mut self, name: &str, data: Rc<Vec<u8>>) {
        self.files.insert(name.to_lowercase().into(), data);
    }

    pub fn has_file(&self, path: &str) -> bool {
        return self.files.contains_key(file_name(path).as_str());
    }

    pub fn add_handle(&mut self, handle: Handle) -> u64 {
        let number = self.next_handle;
        self.next_handle += 1;
        self.handles.insert(number, handle);
        return number;
    }

    pub fn open(&mut self, path: &str) -> Option<u64> {
        let (name, data) = self.files.get_key_value(file_name(path).as_str())?;
        let handle = Handle::File(FileHandle {
            name: Rc::clone(name),
            data: Rc::clone(data),
            position: 0,
            access: 0,
            mode: 0,
        });
        return Some(self.add_handle(handle));
    }

    fn add_section(&mut self, name: String, data: Rc<Vec<u8>>, image: bool) -> Result<u64> {
        let data = if image {
            Rc::new(Pe::parse(data)?.memory_image()?)
        } else {
            data
        };
        return Ok(self.add_handle(Handle::Section { name, data, image }));
    }

    pub fn section(&mut self, handle: u64, attributes: u64) -> Result<Option<u64>> {
        let Some(Handle::File(file)) = self.handles.get(&handle) else {
            return Ok(None);
        };
        let (name, data) = (file.name.to_string(), Rc::clone(&file.data));
        let image = attributes & IMAGE_SECTION_ATTRIBUTE != 0;
        return self.add_section(name, data, image).map(Some);
    }

    pub fn image_section(&mut self, name: &str) -> Result<Option<u64>> {
        let Some((stored, data)) = self.files.get_key_value(name) else {
            return Ok(None);
        };
        let (name, data) = (stored.to_string(), Rc::clone(data));
        return self.add_section(name, data, true).map(Some);
    }

    pub fn views(&self) -> &[View] {
        return &self.views;
    }

    pub fn view_at(&self, base: u64) -> Option<&View> {
        return self.views.iter().find(|view| view.base == base);
    }

    pub fn view_containing(&self, address: u64) -> Option<&View> {
        return self
            .views
            .iter()
            .find(|view| view.base <= address && address < view.base + view.size);
    }

    pub fn view_total_size(&self) -> u64 {
        return self.views.iter().map(|view| view.size).sum();
    }

    pub fn add_view(&mut self, view: View) {
        match self.views.iter_mut().find(|item| item.base == view.base) {
            Some(existing) => *existing = view,
            None => self.views.push(view),
        }
    }

    pub fn remove_view(&mut self, base: u64) -> Option<View> {
        let position = self.views.iter().position(|view| view.base == base)?;
        return Some(self.views.remove(position));
    }

    pub fn prepare_view(
        &mut self,
        handle: u64,
        offset: u64,
        requested_size: u64,
    ) -> Result<(View, Rc<Vec<u8>>)> {
        let Some(Handle::Section { name, data, image }) = self.handles.get(&handle) else {
            return Err(error("invalid section handle"));
        };
        if offset != 0 {
            return Err(error("nonzero section offsets not supported"));
        }
        let size = align_up(data.len() as u64, PAGE_SIZE)?;
        if self.view_total_size() + size > VIEW_LIMIT {
            return Err(error("file mapping limit exceeded"));
        }
        if requested_size != 0 && requested_size != size {
            return Err(error("partial section views not supported"));
        }
        let view = View {
            base: self.next_view,
            size,
            name: name.clone(),
            image: *image,
        };
        let data = Rc::clone(data);
        self.next_view += align_up(size, REGION_ALIGNMENT)? + REGION_ALIGNMENT;
        return Ok((view, data));
    }
}
