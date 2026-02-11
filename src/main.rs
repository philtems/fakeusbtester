use std::{
    collections::HashMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use nix::{
    sys::statvfs::statvfs,
    unistd::Uid,
};
use clap::Parser;
use colored::*;
use rand::{Rng, thread_rng};
use indicatif::{ProgressBar, ProgressStyle, ProgressState};
use std::fmt::Write as FmtWrite;

// Constants
const BLOCK_SIZE: u64 = 65536; // 64 KiB
const UPDATE_INTERVAL: Duration = Duration::from_millis(500);
const MAX_FILE_SIZE: u64 = 1073741824; // 1 GiB
const BLOCK_XOR_MASK: u64 = 0xFACEB00C12345678;

// Block structure (64 KiB)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
struct Block {
    block_number: u64,    // XORed block number
    padding: [u8; 65528], // Random padding
}

impl Block {
    fn new(block_num: u64) -> Self {
        let mut block = Block {
            block_number: block_num ^ BLOCK_XOR_MASK,
            padding: [0; 65528],
        };
        
        let mut rng = thread_rng();
        for byte in block.padding.iter_mut() {
            *byte = rng.gen();
        }
        
        block
    }
    
    fn get_block_number(&self) -> u64 {
        self.block_number ^ BLOCK_XOR_MASK
    }
    
    fn verify(&self, expected_block_num: u64) -> bool {
        self.get_block_number() == expected_block_num
    }
}

// Application arguments
#[derive(Parser, Debug)]
#[command(name = "FakeUSBtester")]
#[command(version = "1.21")]
#[command(about = "Linux USB storage tester with fraud detection")]
#[command(author = "Philippe TEMESI - https://www.tems.be")]
struct Args {
    /// Output file path
    #[arg(default_value = "testfile.dat")]
    file_path: PathBuf,
    
    /// Size to test (e.g., 4G, 2M, 1T) or MAX to fill all available space
    #[arg(default_value = "MAX")]
    size: String,
    
    /// Skip verification after writing
    #[arg(short, long, default_value_t = false)]
    skip_verify: bool,
    
    /// Keep test files after execution
    #[arg(short, long, default_value_t = false)]
    keep_files: bool,
    
    /// Verification only mode (don't write new files)
    #[arg(short = 'v', long, default_value_t = false)]
    verify_only: bool,
    
    /// Disable colors in output
    #[arg(long, default_value_t = false)]
    no_color: bool,
    
    /// Quick test mode (less detailed analysis)
    #[arg(short, long, default_value_t = false)]
    quick: bool,
    
    /// Force writing even if disk space is low
    #[arg(short = 'f', long, default_value_t = false)]
    force: bool,
    
    /// Safety margin percentage for MAX mode (1-100%, default: 99%)
    #[arg(short = 'm', long, default_value_t = 99.0)]
    safety_margin: f64,
}

// Fraud analysis results
#[derive(Debug, Clone)]
struct FraudAnalysis {
    total_blocks_written: u64,
    unique_blocks_found: u64,
    duplicate_blocks: u64,
    first_loop_position: Option<u64>,
    real_capacity_bytes: Option<u64>,
    survival_rate: f64,
    fraud_level: FraudLevel,
    suspected_fraud_type: Option<FraudType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FraudLevel {
    Genuine,        // 100% survivors
    Suspicious,     // 95-99.9%
    ModerateFraud,  // 50-95%
    SevereFraud,    // 1-50%
    TotalFraud,     // <1%
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FraudType {
    Common32GB,     // 32GB real, sold as larger
    Common64GB,     // 64GB real
    Common128GB,    // 128GB real
    CustomLoop,     // Custom loop size
    RandomErrors,   // Random duplications (bad controller)
    Unknown,        // Unknown pattern
}

// Progress display
struct ProgressDisplay {
    pb: Option<ProgressBar>,
    start_time: Instant,
    last_update: Instant,
    message: String,
}

impl ProgressDisplay {
    fn new(total: u64, message: &str) -> Self {
        let pb = if total > 0 {
            let pb = ProgressBar::new(total);
            pb.set_style(
                ProgressStyle::with_template("{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {pos}/{len} ({eta}) {msg}")
                    .unwrap()
                    .with_key("eta", |state: &ProgressState, w: &mut dyn FmtWrite| {
                        write!(w, "{:.1}s", state.eta().as_secs_f64()).unwrap()
                    })
                    .progress_chars("#>-")
            );
            pb.set_message(message.to_string());
            Some(pb)
        } else {
            None
        };
        
        Self {
            pb,
            start_time: Instant::now(),
            last_update: Instant::now(),
            message: message.to_string(),
        }
    }
    
    fn update(&mut self, current: u64, additional_info: Option<&str>) {
        if let Some(pb) = &self.pb {
            pb.set_position(current);
            
            if self.last_update.elapsed() >= UPDATE_INTERVAL {
                let elapsed = self.start_time.elapsed().as_secs_f64();
                if elapsed > 0.0 {
                    let speed_mb = (current * BLOCK_SIZE) as f64 / (1024.0 * 1024.0) / elapsed;
                    let mut msg = format!("{:.2} MB/s", speed_mb);
                    if let Some(info) = additional_info {
                        msg.push_str(&format!(" | {}", info));
                    }
                    pb.set_message(msg);
                }
                self.last_update = Instant::now();
            }
        }
    }
    
    fn finish_with_message(&self, message: &str) {
        if let Some(pb) = &self.pb {
            pb.finish_with_message(message.to_string());
        }
    }
    
    fn finish(&self) {
        self.finish_with_message("Done");
    }
}

// Get available disk space on the specific filesystem
fn get_available_space_on_filesystem(path: &Path, safety_percentage: Option<f64>) -> io::Result<u64> {
    // Get the canonical path to resolve symlinks
    let canonical_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    
    // Get the parent directory if path is a file (or will be a file)
    let check_path = if canonical_path.is_file() || canonical_path.extension().is_some() {
        // It's likely a file path, use its parent directory
        canonical_path.parent().unwrap_or(Path::new("."))
    } else {
        // It's a directory path
        &canonical_path
    };
    
    // Ensure the path exists
    if !check_path.exists() {
        // Try to create parent directories
        if let Some(parent) = check_path.parent() {
            fs::create_dir_all(parent)?;
        }
    }
    
    println!("{} Checking space on filesystem containing: {}", 
        "→".dimmed(), check_path.display());
    
    // Method 1: Use statvfs (most accurate for the specific filesystem)
    match statvfs(check_path.to_str().unwrap_or(".")) {
        Ok(stats) => {
            let available = stats.blocks_available() as u64 * stats.block_size() as u64;
            let total = stats.blocks() as u64 * stats.block_size() as u64;
            let used = total - available;
            
            println!("  {} Total: {:.2} GB", "📊".cyan(), 
                total as f64 / 1_000_000_000.0);
            println!("  {} Used: {:.2} GB", "📊".cyan(), 
                used as f64 / 1_000_000_000.0);
            println!("  {} Available: {:.2} GB", "📊".cyan(), 
                available as f64 / 1_000_000_000.0);
            
            // Apply safety percentage if specified
            let final_available = if let Some(percentage) = safety_percentage {
                // Ensure percentage is between 0 and 100
                let clamped_percentage = percentage.clamp(0.0, 100.0) / 100.0;
                let safe_available = (available as f64 * clamped_percentage) as u64;
                println!("  {} Safe available ({}%): {:.2} GB", "📊".green(),
                    (clamped_percentage * 100.0) as u32, safe_available as f64 / 1_000_000_000.0);
                safe_available
            } else {
                available
            };
            
            return Ok(final_available);
        }
        Err(e) => {
            println!("  {} statvfs failed: {}", "⚠️".yellow(), e);
        }
    }
    
    // Method 2: Use df command for the specific path
    println!("  {} Falling back to df command...", "↪️".yellow());
    
    let output = Command::new("df")
        .arg("-B1")  // Bytes
        .arg("--output=avail")
        .arg(check_path.to_str().unwrap_or("."))
        .output()?;
    
    if output.status.success() {
        let output_str = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = output_str.lines().collect();
        
        // df output: header line then data line
        if lines.len() >= 2 {
            let avail_str = lines[1].trim();
            if let Ok(available) = avail_str.parse::<u64>() {
                println!("  {} Available (df): {:.2} GB", "📊".cyan(),
                    available as f64 / 1_000_000_000.0);
                
                // Apply safety percentage if specified
                let final_available = if let Some(percentage) = safety_percentage {
                    // Ensure percentage is between 0 and 100
                    let clamped_percentage = percentage.clamp(0.0, 100.0) / 100.0;
                    let safe_available = (available as f64 * clamped_percentage) as u64;
                    println!("  {} Safe available ({}%): {:.2} GB", "📊".green(),
                        (clamped_percentage * 100.0) as u32, safe_available as f64 / 1_000_000_000.0);
                    safe_available
                } else {
                    available
                };
                
                return Ok(final_available);
            }
        }
    }
    
    // Method 3: Use df with human-readable output as last resort
    let output = Command::new("df")
        .arg("-h")
        .arg(check_path.to_str().unwrap_or("."))
        .output()?;
    
    if output.status.success() {
        let output_str = String::from_utf8_lossy(&output.stdout);
        println!("  {} df -h output:", "ℹ️".blue());
        for line in output_str.lines() {
            println!("      {}", line.dimmed());
        }
    }
    
    Err(io::Error::new(
        io::ErrorKind::Other,
        format!("Could not determine available space for {}", check_path.display())
    ))
}

// Check if we have enough space before writing
fn check_available_space(path: &Path, required_size: u64, force: bool) -> io::Result<()> {
    match get_available_space_on_filesystem(path, None) {
        Ok(available) => {
            let required_gb = required_size as f64 / 1_000_000_000.0;
            let available_gb = available as f64 / 1_000_000_000.0;
            
            println!("\n{} Space check:", "🔍".cyan());
            println!("  {} Required: {:.2} GB", "→".cyan(), required_gb);
            println!("  {} Available: {:.2} GB", "→".cyan(), available_gb);
            
            if required_size == 0 {
                // MAX mode - use all available space (with safety margin applied later)
                println!("  {} MAX mode: will use available space with safety margin", "⚡".green());
                return Ok(());
            }
            
            if available >= required_size {
                println!("  {} Sufficient space available", "✅".green());
                Ok(())
            } else {
                let missing = required_size - available;
                let missing_gb = missing as f64 / 1_000_000_000.0;
                
                println!("  {} Insufficient space!", "❌".red());
                println!("  {} Missing: {:.2} GB", "→".red(), missing_gb);
                
                if force {
                    println!("  {} Force flag set, attempting with available space", "⚠️".yellow());
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        format!("Insufficient disk space: need {:.2} GB, have {:.2} GB", 
                            required_gb, available_gb)
                    ))
                }
            }
        }
        Err(e) => {
            println!("{} Could not check available space: {}", "⚠️".yellow(), e);
            
            if force {
                println!("  {} Force flag set, continuing anyway", "⚠️".yellow());
                Ok(())
            } else {
                Err(e)
            }
        }
    }
}

// Clear disk cache (requires root)
fn clear_disk_cache() -> io::Result<()> {
    if Uid::effective().is_root() {
        println!("{}", "Clearing disk cache (requires root)...".dimmed());
        let _ = Command::new("sysctl")
            .args(["vm.drop_caches=3"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        thread::sleep(Duration::from_millis(1000));
    } else {
        println!("{}", "Note: Running as non-root, disk cache may affect verification accuracy".yellow());
    }
    Ok(())
}

// Setup interrupt handler (ESC and Ctrl+C)
fn setup_interrupt_handler() -> Arc<AtomicBool> {
    let interrupted = Arc::new(AtomicBool::new(false));
    
    // Handle ESC key
    let interrupted_clone_esc = Arc::clone(&interrupted);
    thread::spawn(move || {
        let stdin = io::stdin();
        loop {
            let mut buffer = [0u8; 1];
            if let Ok(1) = stdin.lock().read(&mut buffer) {
                if buffer[0] == 27 { // ESC key
                    interrupted_clone_esc.store(true, Ordering::Relaxed);
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    
    // Handle Ctrl+C
    let interrupted_clone_ctrlc = Arc::clone(&interrupted);
    ctrlc::set_handler(move || {
        interrupted_clone_ctrlc.store(true, Ordering::Relaxed);
        println!("\n{}", "Interrupt signal received, stopping...".yellow());
    }).expect("Error setting Ctrl-C handler");
    
    interrupted
}

// Generate a single test file with space monitoring
fn generate_test_file(
    path: &Path,
    file_size: u64,
    start_block: &mut u64,
    interrupted: &Arc<AtomicBool>,
    filesystem_root: &Path,
) -> io::Result<u64> {
    let num_blocks = file_size / BLOCK_SIZE;
    if num_blocks == 0 {
        return Ok(0);
    }
    
    let mut display = ProgressDisplay::new(num_blocks, "Writing...");
    
    // Create file with explicit error handling
    let mut file = match fs::File::create(path) {
        Ok(f) => f,
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("Failed to create file {}: {}", path.display(), e)
            ));
        }
    };
    
    let mut total_written = 0u64;
    let mut blocks_written = 0u64;
    let mut last_space_check = Instant::now();
    
    // Buffer for efficient writing (16 blocks = 1MB)
    let buffer_size: u64 = 16;
    let mut write_buffer = Vec::with_capacity((buffer_size * BLOCK_SIZE) as usize);
    
    for chunk_start in (0..num_blocks).step_by(buffer_size as usize) {
        if interrupted.load(Ordering::Relaxed) {
            println!("\n{}", "Operation interrupted by user.".red());
            return Ok(blocks_written);
        }
        
        // Check available space periodically (every 10 seconds)
        if last_space_check.elapsed() >= Duration::from_secs(10) {
            match get_available_space_on_filesystem(filesystem_root, None) {
                Ok(available) => {
                    if available < BLOCK_SIZE * 100 { // Less than 6.4MB remaining
                        println!("\n{} Very low disk space! ({:.1} MB remaining)", 
                            "⚠️".red(), available as f64 / (1024.0 * 1024.0));
                        
                        // Try to continue but warn
                        if available < BLOCK_SIZE * 10 { // Less than 640KB
                            return Err(io::Error::new(
                                io::ErrorKind::StorageFull,
                                "Disk space exhausted during write"
                            ));
                        }
                    }
                }
                Err(e) => {
                    println!("{} Could not check disk space: {}", "⚠️".yellow(), e);
                }
            }
            last_space_check = Instant::now();
        }
        
        let chunk_end = std::cmp::min(chunk_start + buffer_size, num_blocks);
        write_buffer.clear();
        
        // Fill buffer with blocks
        for i in chunk_start..chunk_end {
            let block = Block::new(*start_block + i);
            
            let block_bytes = unsafe {
                std::slice::from_raw_parts(
                    &block as *const Block as *const u8,
                    std::mem::size_of::<Block>()
                )
            };
            
            write_buffer.extend_from_slice(block_bytes);
            total_written += BLOCK_SIZE;
        }
        
        // Write the buffer
        if let Err(e) = file.write_all(&write_buffer) {
            // Check if it's a disk full error
            if e.kind() == io::ErrorKind::StorageFull || e.kind() == io::ErrorKind::WriteZero {
                println!("\n{} Disk full while writing! (at {:.1} MB)", 
                    "💀".red(), total_written as f64 / (1024.0 * 1024.0));
                
                // Try to get final space info
                match get_available_space_on_filesystem(filesystem_root, None) {
                    Ok(available) => {
                        println!("  {} Final available space: {:.1} MB", 
                            "→".red(), available as f64 / (1024.0 * 1024.0));
                    }
                    _ => {}
                }
                
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    format!("Disk full after writing {:.1} MB", 
                        total_written as f64 / (1024.0 * 1024.0))
                ));
            }
            return Err(e);
        }
        
        blocks_written += (chunk_end - chunk_start);
        
        // Update progress every 1MB written
        if blocks_written % 16 == 0 { // 16 blocks = 1MB
            let info = format!("{:.1} MB", total_written as f64 / (1024.0 * 1024.0));
            display.update(blocks_written, Some(&info));
        }
    }
    
    // Flush but don't sync (for speed)
    // if let Err(e) = file.flush() {
    //     println!("{} Warning: flush failed: {}", "⚠️".yellow(), e);
    // }
    
    display.finish_with_message(&format!("Written: {:.1} MB", 
        blocks_written as f64 * BLOCK_SIZE as f64 / (1024.0 * 1024.0)));
    
    *start_block += blocks_written;
    
    Ok(blocks_written)
}

// Generate multiple test files with robust error handling
fn generate_multi_test_files(
    base_path: &Path,
    total_size: u64,
    interrupted: Arc<AtomicBool>,
    force: bool,
    safety_margin: f64,
) -> io::Result<u64> {
    // Validate safety margin
    let clamped_safety_margin = safety_margin.clamp(1.0, 100.0);
    if (safety_margin - clamped_safety_margin).abs() > 0.001 {
        println!("{} Safety margin clamped to {}% (was {}%)", 
            "⚠️".yellow(), clamped_safety_margin, safety_margin);
    }
    
    let mut start_block = 0u64;
    let mut file_index = 1;
    let total_start_time = Instant::now();
    
    // Determine the filesystem root for space checking
    let filesystem_root = {
        let canonical = fs::canonicalize(base_path).unwrap_or_else(|_| base_path.to_path_buf());
        if canonical.is_file() || canonical.extension().is_some() {
            canonical.parent().unwrap_or(Path::new(".")).to_path_buf()
        } else {
            canonical
        }
    };
    
    println!("{} Target filesystem: {}", "🎯".cyan(), filesystem_root.display());
    
    // Check available space before starting (without safety margin for fixed size mode)
    if !force && total_size > 0 {
        check_available_space(&filesystem_root, total_size, force)?;
    }
    
    let initial_size = if total_size == 0 {
        // MAX mode - get available space with safety margin
        match get_available_space_on_filesystem(&filesystem_root, Some(clamped_safety_margin)) {
            Ok(available) => {
                println!("\n{} MAX mode: using {}% of available space ({:.2} GB)", 
                    "⚡".green(), clamped_safety_margin, available as f64 / 1_000_000_000.0);
                println!("  {} Safety margin: {}% reserved for filesystem overhead", 
                    "🔒".blue(), 100.0 - clamped_safety_margin);
                available
            }
            Err(e) => {
                if force {
                    println!("{} Could not determine available space, using 10GB as default", 
                        "⚠️".yellow());
                    10 * 1024 * 1024 * 1024 // 10GB default
                } else {
                    return Err(e);
                }
            }
        }
    } else {
        total_size
    };
    
    let mut remaining_size = initial_size;
    
    let total_gb = remaining_size as f64 / 1_000_000_000.0;
    println!("\n{} {:.2} GB", "Total size to write:".cyan(), total_gb);
    
    let mut files_created = 0;
    let mut total_written = 0u64;
    let mut last_report_time = Instant::now();
    
    while remaining_size > 0 {
        let file_size = if remaining_size > MAX_FILE_SIZE {
            MAX_FILE_SIZE
        } else {
            remaining_size
        };
        
        let file_path = if let Some(extension) = base_path.extension() {
            let stem = base_path.file_stem().unwrap_or_default();
            let parent = base_path.parent().unwrap_or(Path::new("."));
            let new_stem = format!("{}_{}", stem.to_string_lossy(), file_index);
            parent.join(new_stem).with_extension(extension)
        } else {
            let mut new_path = base_path.to_path_buf();
            new_path.set_file_name(format!("{}_{}", 
                base_path.file_name().unwrap_or_default().to_string_lossy(), 
                file_index));
            new_path
        };
        
        let file_size_mb = file_size as f64 / (1024.0 * 1024.0);
        let file_size_gb = file_size as f64 / 1_000_000_000.0;
        
        println!("\n{} {}: {}", "Creating file".cyan(), file_index, file_path.display());
        println!("{} {:.2} MB ({:.2} GB)", "File size:".cyan(), file_size_mb, file_size_gb);
        
        // Periodic space report
        if last_report_time.elapsed() >= Duration::from_secs(30) {
            match get_available_space_on_filesystem(&filesystem_root, None) {
                Ok(available) => {
                    let used_gb = total_written as f64 / 1_000_000_000.0;
                    let remaining_gb = available as f64 / 1_000_000_000.0;
                    println!("  {} Progress: {:.1} GB written, {:.1} GB remaining", 
                        "📊".blue(), used_gb, remaining_gb);
                }
                _ => {}
            }
            last_report_time = Instant::now();
        }
        
        let file_start_time = Instant::now();
        
        match generate_test_file(&file_path, file_size, &mut start_block, &interrupted, &filesystem_root) {
            Ok(blocks_written) => {
                let actual_written = blocks_written * BLOCK_SIZE;
                let elapsed = file_start_time.elapsed().as_secs_f64();
                let speed = if elapsed > 0.0 {
                    actual_written as f64 / (1024.0 * 1024.0) / elapsed
                } else {
                    0.0
                };
                println!("{} {:.1} seconds ({:.1} MB/s)", "Created in:".dimmed(), elapsed, speed);
                
                if blocks_written * BLOCK_SIZE < file_size {
                    // Fichier partiellement écrit (disque plein)
                    println!("{} File partially written due to disk full", "⚠️".yellow());
                    total_written += actual_written;
                    files_created += 1;
                    
                    // Sortir de la boucle car le disque est plein
                    break;
                } else {
                    remaining_size = remaining_size.saturating_sub(file_size);
                    total_written += file_size;
                    file_index += 1;
                    files_created += 1;
                }
            }
            Err(e) => {
                // Handle specific errors
                if e.kind() == io::ErrorKind::StorageFull {
                    println!("\n{} DISK FULL while writing file {}", "💀".red().bold(), file_index);
                    println!("  {} Written so far: {:.2} GB", "→".yellow(), 
                        total_written as f64 / 1_000_000_000.0);
                    
                    // Nettoyer le fichier partiel
                    let _ = fs::remove_file(&file_path);
                    
                    // Sortir de la boucle mais continuer avec les tests existants
                    break;
                } else {
                    println!("{} Failed to create file: {}", "Error:".red(), e);
                    
                    // Nettoyer le fichier partiel
                    let _ = fs::remove_file(&file_path);
                    
                    if force {
                        println!("  {} Force flag set, skipping this file", "⚠️".yellow());
                        continue;
                    } else {
                        return Err(e);
                    }
                }
            }
        }
        
        if interrupted.load(Ordering::Relaxed) {
            println!("\n{}", "Operation interrupted by user.".red());
            break;
        }
    }
    
    let total_elapsed = total_start_time.elapsed().as_secs_f64();
    let total_written_gb = total_written as f64 / 1_000_000_000.0;
    let avg_speed = if total_elapsed > 0.0 {
        total_written_gb * 1000.0 / total_elapsed // MB/s
    } else {
        0.0
    };
    
    println!("\n{}", "=".repeat(60).cyan());
    println!("{} {} file(s) created/partially written", "✓".green(), files_created);
    println!("{} Total written: {:.2} GB", "→".dimmed(), total_written_gb);
    println!("{} Total time: {:.1} seconds", "→".dimmed(), total_elapsed);
    println!("{} Average speed: {:.1} MB/s", "→".dimmed(), avg_speed);
    
    // Final space report
    match get_available_space_on_filesystem(&filesystem_root, None) {
        Ok(available) => {
            let remaining_gb = available as f64 / 1_000_000_000.0;
            println!("{} Remaining space: {:.2} GB", "→".dimmed(), remaining_gb);
        }
        _ => {}
    }
    
    if interrupted.load(Ordering::Relaxed) {
        println!("{}", "⚠️  Operation interrupted - test may be incomplete".yellow());
    } else if total_written < initial_size && initial_size > 0 {
        println!("{}", "⚠️  Test incomplete - disk full or errors occurred".yellow());
        println!("  {} Will verify the {} GB that were successfully written", 
            "→".yellow(), total_written_gb);
    } else {
        println!("{}", "✓ All files generated successfully".green());
    }
    
    Ok(total_written)
}

// Collect all test files
fn collect_test_files(base_path: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    
    // First check the base file
    if base_path.exists() && base_path.is_file() {
        files.push(base_path.to_path_buf());
    }
    
    // Then check numbered files
    let mut file_index = 1;
    loop {
        let file_path = if let Some(extension) = base_path.extension() {
            let stem = base_path.file_stem().unwrap_or_default();
            let parent = base_path.parent().unwrap_or(Path::new("."));
            let new_stem = format!("{}_{}", stem.to_string_lossy(), file_index);
            parent.join(new_stem).with_extension(extension)
        } else {
            let mut new_path = base_path.to_path_buf();
            new_path.set_file_name(format!("{}_{}", 
                base_path.file_name().unwrap_or_default().to_string_lossy(), 
                file_index));
            new_path
        };
        
        if file_path.exists() && file_path.is_file() {
            files.push(file_path);
            file_index += 1;
        } else {
            break;
        }
    }
    
    files
}

// Verify files with fraud detection
fn verify_with_fraud_detection(
    base_path: &Path,
    interrupted: Arc<AtomicBool>,
    _quick_mode: bool,
) -> io::Result<FraudAnalysis> {
    println!("{}", "Clearing disk cache for accurate verification...".dimmed());
    clear_disk_cache()?;
    thread::sleep(Duration::from_millis(500));
    
    let files = collect_test_files(base_path);
    if files.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, 
            "No test files found to verify"));
    }
    
    println!("\n{} {} file(s) to verify", "Found".cyan(), files.len());
    
    let mut unique_blocks = HashMap::new();
    let mut total_blocks_read = 0u64;
    let mut duplicate_blocks = 0u64;
    let mut first_loop_at = None;
    let mut expected_block_num = 0u64;
    
    let total_files = files.len();
    
    for (file_idx, file_path) in files.iter().enumerate() {
        let file_num = file_idx + 1;
        
        println!("\n{} {}/{}: {}", "Verifying file".white().bold(), 
            file_num, total_files, file_path.display());
        
        let mut file = fs::File::open(file_path)?;
        let file_size = file.metadata()?.len();
        let blocks_in_file = file_size / BLOCK_SIZE;
        
        if blocks_in_file == 0 {
            println!("{}", "  Empty file, skipping".yellow());
            continue;
        }
        
        let file_size_mb = file_size as f64 / (1024.0 * 1024.0);
        println!("{} {:.1} MB ({} blocks)", "  Size:".dimmed(), file_size_mb, blocks_in_file);
        
        let mut display = ProgressDisplay::new(blocks_in_file, "Reading...");
        let mut buffer = vec![0u8; BLOCK_SIZE as usize];
        
        for block_idx in 0..blocks_in_file {
            if interrupted.load(Ordering::Relaxed) {
                println!("\n{}", "Verification interrupted by user.".red());
                return Err(io::Error::new(io::ErrorKind::Interrupted, 
                    "Verification interrupted"));
            }
            
            file.read_exact(&mut buffer)?;
            
            let block = unsafe { &*(buffer.as_ptr() as *const Block) };
            let block_num = block.get_block_number();
            
            // Check for duplicates
            match unique_blocks.entry(block_num) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    duplicate_blocks += 1;
                    let (first_position, count) = entry.get_mut();
                    
                    // First loop detection
                    if first_loop_at.is_none() {
                        first_loop_at = Some(expected_block_num);
                        
                        let loop_gb = expected_block_num as f64 * BLOCK_SIZE as f64 / 1_000_000_000.0;
                        let first_gb = *first_position as f64 * BLOCK_SIZE as f64 / 1_000_000_000.0;
                        
                        println!("\n{} {} DETECTED!", "⚠️".red().bold(), "LOOP".red().bold());
                        println!("  {} Block #{} duplicated", "→".red(), block_num);
                        println!("  {} First written at: {:.2} GB", "→".red(), first_gb);
                        println!("  {} Duplicated at: {:.2} GB", "→".red(), loop_gb);
                    }
                    
                    *count += 1;
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert((expected_block_num, 1u32));
                }
            }
            
            total_blocks_read += 1;
            expected_block_num += 1;
            
            // Update progress every 128 blocks
            if block_idx % 128 == 0 {
                let unique_count = unique_blocks.len();
                let info = format!("Unique: {} | Dup: {}", 
                    format_number(unique_count as u64),
                    format_number(duplicate_blocks));
                display.update(block_idx + 1, Some(&info));
            }
        }
        
        display.finish_with_message(&format!("Verified: {} blocks", blocks_in_file));
    }
    
    // Calculate statistics
    let unique_count = unique_blocks.len() as u64;
    let survival_rate = if total_blocks_read > 0 {
        unique_count as f64 / total_blocks_read as f64 * 100.0
    } else {
        0.0
    };
    
    // Estimate real capacity
    let real_capacity = estimate_real_capacity(&unique_blocks, total_blocks_read);
    
    // Detect fraud type
    let fraud_type = detect_fraud_type(&unique_blocks, first_loop_at, survival_rate);
    
    // Determine fraud level
    let fraud_level = determine_fraud_level(survival_rate);
    
    Ok(FraudAnalysis {
        total_blocks_written: total_blocks_read,
        unique_blocks_found: unique_count,
        duplicate_blocks,
        first_loop_position: first_loop_at,
        real_capacity_bytes: real_capacity,
        survival_rate,
        fraud_level,
        suspected_fraud_type: fraud_type,
    })
}

// Estimate real capacity
fn estimate_real_capacity(
    unique_blocks: &HashMap<u64, (u64, u32)>, // block_num -> (first_position, count)
    total_written: u64,
) -> Option<u64> {
    if unique_blocks.is_empty() {
        return None;
    }
    
    let max_block = unique_blocks.keys().max().copied().unwrap_or(0);
    let min_block = unique_blocks.keys().min().copied().unwrap_or(0);
    
    // If we wrote more blocks than the maximum unique block number found,
    // there must be looping
    if total_written > max_block + 1 {
        let unique_range = max_block - min_block + 1;
        return Some(unique_range * BLOCK_SIZE);
    }
    
    // Try to detect patterns in the unique blocks
    let mut sorted: Vec<u64> = unique_blocks.keys().copied().collect();
    sorted.sort();
    
    // Look for large gaps that might indicate looping
    let mut max_gap = 0u64;
    for i in 1..sorted.len() {
        let gap = sorted[i] - sorted[i-1];
        if gap > max_gap {
            max_gap = gap;
        }
    }
    
    // If there's a gap significantly larger than average, it might be loop size
    if max_gap > sorted.len() as u64 * 2 {
        Some(max_gap * BLOCK_SIZE)
    } else {
        None
    }
}

// Detect fraud type
fn detect_fraud_type(
    _unique_blocks: &HashMap<u64, (u64, u32)>,
    first_loop: Option<u64>,
    survival_rate: f64,
) -> Option<FraudType> {
    if survival_rate > 99.9 {
        return None; // Probably genuine
    }
    
    if let Some(loop_pos) = first_loop {
        let loop_gb = loop_pos as f64 * BLOCK_SIZE as f64 / 1_000_000_000.0;
        
        // Common fraud sizes
        if (loop_gb - 32.0).abs() < 1.0 {
            return Some(FraudType::Common32GB);
        } else if (loop_gb - 64.0).abs() < 2.0 {
            return Some(FraudType::Common64GB);
        } else if (loop_gb - 128.0).abs() < 4.0 {
            return Some(FraudType::Common128GB);
        } else {
            return Some(FraudType::CustomLoop);
        }
    }
    
    // No clear loop pattern
    if survival_rate < 50.0 {
        Some(FraudType::RandomErrors)
    } else {
        Some(FraudType::Unknown)
    }
}

// Determine fraud level
fn determine_fraud_level(survival_rate: f64) -> FraudLevel {
    match survival_rate {
        r if r >= 99.9 => FraudLevel::Genuine,
        r if r >= 95.0 => FraudLevel::Suspicious,
        r if r >= 50.0 => FraudLevel::ModerateFraud,
        r if r >= 1.0 => FraudLevel::SevereFraud,
        _ => FraudLevel::TotalFraud,
    }
}

// Display fraud analysis report
fn display_fraud_report(analysis: &FraudAnalysis) {
    println!("\n{}", "=".repeat(70).cyan());
    println!("{}", "  FRAUD ANALYSIS REPORT".bold().white());
    println!("{}", "=".repeat(70).cyan());
    
    // Statistics
    println!("\n📊 {}", "STATISTICS:".bold());
    println!("   {} Blocks written: {}", "→".green(), 
        format_number(analysis.total_blocks_written));
    println!("   {} Unique blocks found: {}", "→".green(),
        format_number(analysis.unique_blocks_found));
    println!("   {} Duplicate blocks: {}", "→".yellow(),
        format_number(analysis.duplicate_blocks));
    println!("   {} Survival rate: {:.4}%", "→".cyan(),
        analysis.survival_rate);
    
    // Capacities
    let written_gb = analysis.total_blocks_written as f64 * BLOCK_SIZE as f64 / 1_000_000_000.0;
    let unique_gb = analysis.unique_blocks_found as f64 * BLOCK_SIZE as f64 / 1_000_000_000.0;
    
    println!("\n💾 {}", "CAPACITIES:".bold());
    println!("   {} Total written: {:.2} GB", "→".blue(), written_gb);
    println!("   {} Unique capacity: {:.2} GB", "→".blue(), unique_gb);
    
    if let Some(real_bytes) = analysis.real_capacity_bytes {
        let real_gb = real_bytes as f64 / 1_000_000_000.0;
        let fraud_percent = (1.0 - (real_gb / written_gb)) * 100.0;
        
        println!("   {} Estimated real capacity: {:.2} GB", "→".magenta(), real_gb);
        println!("   {} Advertised vs Real: {:.1} GB vs {:.1} GB", "→".magenta(),
            written_gb, real_gb);
        println!("   {} Fraud percentage: {:.1}%", "→".red(), fraud_percent);
    }
    
    // Fraud level
    println!("\n⚠️  {}", "FRAUD LEVEL:".bold());
    match analysis.fraud_level {
        FraudLevel::Genuine => {
            println!("   {} {}", "✅".green(), "GENUINE - Storage device appears authentic".green().bold());
            println!("   {} All blocks are unique, no duplication detected.", "✓".green());
        }
        FraudLevel::Suspicious => {
            println!("   {} {}", "⚠️".yellow(), "SUSPICIOUS - Minor issues detected".yellow());
            println!("   {} Some duplications found, could be cache issues or minor defects.", "?".yellow());
        }
        FraudLevel::ModerateFraud => {
            println!("   {} {}", "🚨".red(), "MODERATE FRAUD - Capacity likely exaggerated".red());
            println!("   {} Survival rate {:.1}% - Capacity may be {:.0}x less than advertised", 
                "!".red(), analysis.survival_rate, 100.0 / analysis.survival_rate);
        }
        FraudLevel::SevereFraud => {
            println!("   {} {}", "🔥".red().bold(), "SEVERE FRAUD - Fake capacity detected".red().bold());
            println!("   {} Only {:.1}% of blocks survived!", 
                "‼️".red(), analysis.survival_rate);
        }
        FraudLevel::TotalFraud => {
            println!("   {} {}", "☠️".red().bold(), "TOTAL FRAUD - Completely fake USB drive!".red().bold());
            println!("   {} Almost no unique blocks - Complete looping detected!", 
                "⚡".red());
        }
    }
    
    // Fraud type detection
    if let Some(fraud_type) = analysis.suspected_fraud_type {
        println!("\n🔍 {}", "FRAUD TYPE DETECTION:".bold());
        
        match fraud_type {
            FraudType::Common32GB => {
                println!("   {} {}", "🎯".purple(), "COMMON 32GB FRAUD".purple().bold());
                println!("   {} Typical pattern: 32GB real capacity sold as larger size", "→".purple());
                if let Some(loop_pos) = analysis.first_loop_position {
                    println!("   {} Loop detected at: {:.2} GB", "↻".cyan(),
                        loop_pos as f64 * BLOCK_SIZE as f64 / 1_000_000_000.0);
                }
            }
            FraudType::Common64GB => {
                println!("   {} {}", "🎯".purple(), "COMMON 64GB FRAUD".purple());
                println!("   {} Typical pattern: 64GB real capacity", "→".purple());
            }
            FraudType::Common128GB => {
                println!("   {} {}", "🎯".purple(), "COMMON 128GB FRAUD".purple());
                println!("   {} Typical pattern: 128GB real capacity", "→".purple());
            }
            FraudType::CustomLoop => {
                println!("   {} {}", "🎯".purple(), "CUSTOM LOOP PATTERN".purple());
                if let Some(loop_pos) = analysis.first_loop_position {
                    println!("   {} Custom loop size: {:.2} GB", "→".purple(),
                        loop_pos as f64 * BLOCK_SIZE as f64 / 1_000_000_000.0);
                }
            }
            FraudType::RandomErrors => {
                println!("   {} {}", "🌀".yellow(), "RANDOM ERRORS PATTERN".yellow());
                println!("   {} Duplications appear random, may indicate bad controller or defective media", "→".yellow());
            }
            FraudType::Unknown => {
                println!("   {} {}", "❓".yellow(), "UNKNOWN PATTERN".yellow());
                println!("   {} Unusual duplication pattern detected", "→".yellow());
            }
        }
    }
    
    // Recommendations
    println!("\n💡 {}", "RECOMMENDATIONS:".bold());
    match analysis.fraud_level {
        FraudLevel::Genuine => {
            println!("   {} Storage device appears authentic and functional.", "👍".green());
            println!("   {} Device can be trusted for data storage.", "✅".green());
        }
        FraudLevel::Suspicious => {
            println!("   {} Monitor the device, perform additional tests.", "👀".yellow());
            println!("   {} Run extended diagnostics with tools like badblocks.", "🔧".yellow());
            println!("   {} Do not store critical data without further testing.", "⚠️".yellow());
        }
        FraudLevel::ModerateFraud => {
            println!("   {} DO NOT USE for important data!", "🚫".red());
            println!("   {} Return the product if possible.", "↩️".red());
            println!("   {} Format and use only for non-critical temporary storage.", "💾".red());
        }
        FraudLevel::SevereFraud | FraudLevel::TotalFraud => {
            println!("   {} STOP USING IMMEDIATELY!", "🛑".red().bold());
            println!("   {} Format and dispose of the device.", "🗑️".red());
            println!("   {} Report the seller if recently purchased.", "👮".red());
            println!("   {} Data loss is guaranteed with this device.", "💀".red());
        }
    }
    
    println!("\n{}", "=".repeat(70).cyan());
}

// Delete test files
fn delete_test_files(base_path: &Path) -> io::Result<()> {
    println!("\n{}", "Cleaning up test files...".dimmed());
    
    let mut deleted_count = 0;
    let mut errors = Vec::new();
    
    // Delete base file
    if base_path.exists() && base_path.is_file() {
        match fs::remove_file(base_path) {
            Ok(_) => {
                // println!("{} {}", "Deleted:".green(), base_path.display());
                deleted_count += 1;
            }
            Err(e) => {
                errors.push(format!("Failed to delete {}: {}", base_path.display(), e));
            }
        }
    }
    
    // Delete numbered files
    let mut file_index = 1;
    loop {
        let file_to_delete = if let Some(extension) = base_path.extension() {
            let stem = base_path.file_stem().unwrap_or_default();
            let parent = base_path.parent().unwrap_or(Path::new("."));
            let new_stem = format!("{}_{}", stem.to_string_lossy(), file_index);
            parent.join(new_stem).with_extension(extension)
        } else {
            let mut new_path = base_path.to_path_buf();
            new_path.set_file_name(format!("{}_{}", 
                base_path.file_name().unwrap_or_default().to_string_lossy(), 
                file_index));
            new_path
        };
        
        if file_to_delete.exists() && file_to_delete.is_file() {
            match fs::remove_file(&file_to_delete) {
                Ok(_) => {
                    // println!("{} {}", "Deleted:".green(), file_to_delete.display());
                    deleted_count += 1;
                }
                Err(e) => {
                    errors.push(format!("Failed to delete {}: {}", file_to_delete.display(), e));
                }
            }
            file_index += 1;
        } else {
            break;
        }
    }
    
    if deleted_count > 0 {
        println!("{} {} file(s) deleted", "✓".green(), deleted_count);
    } else {
        println!("{}", "No test files found to delete".dimmed());
    }
    
    if !errors.is_empty() {
        for error in &errors {
            eprintln!("{}", error.yellow());
        }
        return Err(io::Error::new(io::ErrorKind::Other, 
            "Failed to delete some files"));
    }
    
    Ok(())
}

// Parse size string (e.g., "4G", "2M", "1T")
fn parse_size(size_str: &str) -> Option<u64> {
    if size_str.is_empty() {
        return None;
    }
    
    let size_lower = size_str.to_lowercase();
    let mut numeric_part = String::new();
    let mut unit_part = String::new();
    
    for c in size_lower.chars() {
        if c.is_digit(10) {
            numeric_part.push(c);
        } else {
            unit_part.push(c);
        }
    }
    
    if numeric_part.is_empty() {
        return None;
    }
    
    let base_value = numeric_part.parse::<u64>().ok()?;
    
    match unit_part.as_str() {
        "k" | "kb" => Some(base_value * 1024),
        "m" | "mb" => Some(base_value * 1024 * 1024),
        "g" | "gb" => Some(base_value * 1024 * 1024 * 1024),
        "t" | "tb" => Some(base_value * 1024 * 1024 * 1024 * 1024),
        _ => Some(base_value), // Assume bytes
    }
}

// Format large numbers
fn format_number(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}B", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        format!("{}", n)
    }
}

// Main function
fn main() -> io::Result<()> {
    let args = Args::parse();
    
    // Validate safety margin
    if args.safety_margin < 1.0 || args.safety_margin > 100.0 {
        eprintln!("{} Safety margin must be between 1 and 100%", "Error:".red());
        std::process::exit(1);
    }
    
    // Configure colors
    if args.no_color {
        colored::control::set_override(false);
    }
    
    // Print header
    println!("{}", "FakeUSBtester v1.21".cyan().bold());
    println!("Linux USB storage tester with fraud detection");
    // println!("MAX mode uses configurable safety margin (default: 99%)");
    println!("2025, Philippe TEMESI - https://www.tems.be");
    println!();
    
    // Parse size
    let file_size = if args.size.to_uppercase() == "MAX" {
        0
    } else {
        parse_size(&args.size).unwrap_or_else(|| {
            eprintln!("{} Invalid size format: {}", "Error:".red(), args.size);
            eprintln!("Valid formats: 4G, 2M, 1T or MAX");
            std::process::exit(1);
        })
    };
    
    // Setup interrupt handler
    let interrupted = setup_interrupt_handler();
    
    println!("{}", "Press ESC (or Ctrl+C) at any time to interrupt...".dimmed());
    println!();
    
    if args.verify_only {
        // Verification only mode
        match verify_with_fraud_detection(&args.file_path, interrupted, args.quick) {
            Ok(analysis) => {
                display_fraud_report(&analysis);
                
                match analysis.fraud_level {
                    FraudLevel::Genuine | FraudLevel::Suspicious => {
                        println!("\n{}", "✓ Verification completed successfully".green());
                        Ok(())
                    }
                    _ => {
                        println!("\n{}", "❌ FRAUD DETECTED - Device is not authentic".red().bold());
                        Err(io::Error::new(io::ErrorKind::InvalidData, 
                            "USB fraud detected"))
                    }
                }
            }
            Err(e) => {
                eprintln!("{} Verification failed: {}", "Error:".red(), e);
                Err(e)
            }
        }
    } else {
        // Write + verify mode
        println!("{}", "Starting write test phase...".cyan().bold());
        println!("{}", "-".repeat(60).dimmed());
        
        let write_result = generate_multi_test_files(
            &args.file_path, 
            file_size, 
            Arc::clone(&interrupted), 
            args.force,
            args.safety_margin
        );
        
        match write_result {
            Ok(total_written) => {
                println!("\n{}", "Write phase completed".green());
                if total_written == 0 {
                    println!("{}", "⚠️  No data was written, skipping verification".yellow());
                    if !args.keep_files {
                        println!("{}", "Attempting to clean up any partial files...".yellow());
                        let _ = delete_test_files(&args.file_path);
                    }
                    return Ok(());
                }
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::StorageFull {
                    println!("\n{}", "⚠️  Disk full error encountered".yellow());
                    println!("  {} Continuing with verification of written data...", "→".yellow());
                } else {
                    eprintln!("\n{} Write phase failed: {}", "Error:".red(), e);
                    
                    if !args.keep_files {
                        println!("{}", "Attempting to clean up partial files...".yellow());
                        let _ = delete_test_files(&args.file_path);
                    }
                    
                    return Err(e);
                }
            }
        }
        
        if !args.skip_verify {
            println!("\n{}", "Starting verification and fraud analysis...".cyan().bold());
            println!("{}", "-".repeat(60).dimmed());
            
            match verify_with_fraud_detection(&args.file_path, interrupted, args.quick) {
                Ok(analysis) => {
                    display_fraud_report(&analysis);
                    
                    // Warn if fraud detected
                    if analysis.fraud_level >= FraudLevel::ModerateFraud {
                        println!("\n{}", "⚠️  WARNING: Fraudulent storage device detected!".red().bold().blink());
                    }
                }
                Err(e) => {
                    eprintln!("{} Verification failed: {}", "Warning:".yellow(), e);
                }
            }
        }
        
        // Cleanup
        if !args.keep_files {
            if let Err(e) = delete_test_files(&args.file_path) {
                eprintln!("{} Cleanup failed: {}", "Warning:".yellow(), e);
            }
        }
        
        println!("\n{}", "Test completed successfully".green().bold());
        Ok(())
    }
}

