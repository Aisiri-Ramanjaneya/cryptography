'use client'

import React, { useState, useRef } from 'react';
import { 
  Lock, 
  Unlock, 
  FileText, 
  UploadCloud, 
  Eye, 
  EyeOff, 
  ShieldCheck, 
  Download, 
  RefreshCw,
  AlertCircle,
  FileKey
} from 'lucide-react';

const CRYPTO_CONFIG = {
  algoName: 'AES-GCM',
  algoLength: 256,
  kdfName: 'PBKDF2',
  hashName: 'SHA-256',
  iterations: 100000, // High iteration count to resist brute-force
  saltLength: 16,     // Bytes
  ivLength: 12
};

export default function SecureVault() {
  const [activeTab, setActiveTab] = useState('encrypt'); // 'encrypt' | 'decrypt'
  const [file, setFile] = useState(null);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [status, setStatus] = useState('idle'); // 'idle' | 'processing' | 'success' | 'error'
  const [statusMessage, setStatusMessage] = useState('');
  const [processedFile, setProcessedFile] = useState(null); // { url, name, size }
  const [progress, setProgress] = useState(0);

  const fileInputRef = useRef(null);

 
  const deriveKey = async (password, salt) => {
    const enc = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );

    return window.crypto.subtle.deriveKey(
      {
        name: CRYPTO_CONFIG.kdfName,
        salt: salt,
        iterations: CRYPTO_CONFIG.iterations,
        hash: CRYPTO_CONFIG.hashName
      },
      keyMaterial,
      { name: CRYPTO_CONFIG.algoName, length: CRYPTO_CONFIG.algoLength },
      false,
      ["encrypt", "decrypt"]
    );
  };

  const handleEncrypt = async () => {
    if (!file || !password) return;

    try {
      setStatus('processing');
      setStatusMessage('Reading file...');
      setProgress(10);

      const fileData = await file.arrayBuffer();
      
      setStatusMessage('Generating secure keys...');
      setProgress(30);
      // Generate random Salt and IV
      const salt = window.crypto.getRandomValues(new Uint8Array(CRYPTO_CONFIG.saltLength));
      const iv = window.crypto.getRandomValues(new Uint8Array(CRYPTO_CONFIG.ivLength));

      const key = await deriveKey(password, salt);

      setStatusMessage('Encrypting data (AES-256-GCM)...');
      setProgress(60);

      const encryptedContent = await window.crypto.subtle.encrypt(
        {
          name: CRYPTO_CONFIG.algoName,
          iv: iv
        },
        key,
        fileData
      );

      setStatusMessage('Finalizing package...');
      setProgress(90);
      // Combine Salt + IV + Encrypted Data into one buffer
      const combinedBuffer = new Uint8Array(
        salt.byteLength + iv.byteLength + encryptedContent.byteLength
      );
      combinedBuffer.set(salt, 0);
      combinedBuffer.set(iv, salt.byteLength);
      combinedBuffer.set(new Uint8Array(encryptedContent), salt.byteLength + iv.byteLength);

      const blob = new Blob([combinedBuffer], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);

      setProcessedFile({
        url,
        name: `${file.name}.enc`,
        size: blob.size
      });
      
      setProgress(100);
      setStatus('success');
      setStatusMessage('File encrypted successfully.');

    } catch (err) {
      console.error(err);
      setStatus('error');
      setStatusMessage('Encryption failed. Please check memory limits for large files.');
    }
  };

  const handleDecrypt = async () => {
    if (!file || !password) return;

    try {
      setStatus('processing');
      setStatusMessage('Reading encrypted file...');
      setProgress(10);

      const fileBuffer = await file.arrayBuffer();
      const inputData = new Uint8Array(fileBuffer);

      if (inputData.length < CRYPTO_CONFIG.saltLength + CRYPTO_CONFIG.ivLength) {
        throw new Error("Invalid file format: File is too small.");
      }

      setStatusMessage('Extracting security headers...');
      setProgress(30);

      const salt = inputData.slice(0, CRYPTO_CONFIG.saltLength);
      const iv = inputData.slice(CRYPTO_CONFIG.saltLength, CRYPTO_CONFIG.saltLength + CRYPTO_CONFIG.ivLength);
      const encryptedData = inputData.slice(CRYPTO_CONFIG.saltLength + CRYPTO_CONFIG.ivLength);

      const key = await deriveKey(password, salt);

      setStatusMessage('Decrypting data...');
      setProgress(60);
      // Attempt decryption. This will throw if password is wrong (integrity check fails)
      const decryptedContent = await window.crypto.subtle.decrypt(
        {
          name: CRYPTO_CONFIG.algoName,
          iv: iv
        },
        key,
        encryptedData
      );

      setStatusMessage('Restoring original file...');
      setProgress(90);

      const blob = new Blob([decryptedContent], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      // Remove .enc extension if present for the output name
      let originalName = file.name.replace(/\.enc$/, '');
      if (originalName === file.name) originalName = `decrypted_${file.name}`;

      setProcessedFile({
        url,
        name: originalName,
        size: blob.size
      });

      setProgress(100);
      setStatus('success');
      setStatusMessage('File decrypted successfully.');

    } catch (err) {
      console.error(err);
      setStatus('error');
      setStatusMessage('Decryption failed. Incorrect password or corrupted file.');
    }
  };

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
      setStatus('idle');
      setProcessedFile(null);
      setProgress(0);
    }
  };

  const resetAll = () => {
    setFile(null);
    setPassword('');
    setStatus('idle');
    setProcessedFile(null);
    setProgress(0);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    e.stopPropagation();
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setFile(e.dataTransfer.files[0]);
      setStatus('idle');
      setProcessedFile(null);
    }
  };

  const switchTab = (tab) => {
    if (tab !== activeTab) {
      setActiveTab(tab);
      resetAll();
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-800 font-sans selection:bg-blue-100 selection:text-blue-900">
      <header className="bg-white border-b border-slate-200 px-6 py-4 flex items-center justify-between sticky top-0 z-10 shadow-sm">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-8 h-8 text-blue-600" />
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900">SecureVault</h1>
            <p className="text-xs text-slate-500 font-medium">100% Offline Local Encryption</p>
          </div>
        </div>
        <div className="hidden md:flex items-center gap-2 text-xs font-semibold text-slate-400 bg-slate-100 px-3 py-1.5 rounded-full border border-slate-200">
          <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse"></div>
          Client-Side Only
        </div>
      </header>

      <main className="max-w-xl mx-auto px-4 py-12">
        <div className="grid grid-cols-2 gap-2 p-1 bg-slate-200 rounded-xl mb-8">
          <button
            onClick={() => switchTab('encrypt')}
            className={`flex items-center justify-center gap-2 py-3 rounded-lg text-sm font-semibold transition-all duration-200 ${
              activeTab === 'encrypt' 
                ? 'bg-white text-blue-600 shadow-sm' 
                : 'text-slate-500 hover:text-slate-700 hover:bg-slate-200/50'
            }`}
          >
            <Lock className="w-4 h-4" />
            Encrypt File
          </button>
          <button
            onClick={() => switchTab('decrypt')}
            className={`flex items-center justify-center gap-2 py-3 rounded-lg text-sm font-semibold transition-all duration-200 ${
              activeTab === 'decrypt' 
                ? 'bg-white text-indigo-600 shadow-sm' 
                : 'text-slate-500 hover:text-slate-700 hover:bg-slate-200/50'
            }`}
          >
            <Unlock className="w-4 h-4" />
            Decrypt File
          </button>
        </div>

        <div className="bg-white rounded-2xl shadow-xl border border-slate-100 overflow-hidden">
          <div className={`px-8 py-6 border-b border-slate-100 ${
            activeTab === 'encrypt' ? 'bg-blue-50/50' : 'bg-indigo-50/50'
          }`}>
            <h2 className="text-lg font-bold text-slate-800 flex items-center gap-2">
              {activeTab === 'encrypt' ? 'Protect a Document' : 'Unlock a Document'}
            </h2>
            <p className="text-sm text-slate-500 mt-1">
              {activeTab === 'encrypt' 
                ? 'Select a file to encrypt using AES-256-GCM.' 
                : 'Upload an .enc file to restore the original.'}
            </p>
          </div>

          <div className="p-8 space-y-6">
            <div 
              onDragOver={handleDragOver}
              onDrop={handleDrop}
              className={`relative border-2 border-dashed rounded-xl p-8 text-center transition-all duration-200 ${
                file 
                  ? 'border-green-400 bg-green-50' 
                  : 'border-slate-300 hover:border-blue-400 hover:bg-slate-50'
              }`}
            >
              <input 
                type="file" 
                ref={fileInputRef}
                onChange={handleFileChange}
                className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
                disabled={status === 'processing' || status === 'success'}
              />
              
              <div className="flex flex-col items-center justify-center gap-3">
                {file ? (
                  <>
                    <div className="w-12 h-12 bg-white rounded-full flex items-center justify-center shadow-sm border border-green-200">
                      {activeTab === 'encrypt' ? <FileText className="w-6 h-6 text-green-600"/> : <FileKey className="w-6 h-6 text-green-600"/>}
                    </div>
                    <div className="text-left">
                      <p className="font-semibold text-slate-900 truncate max-w-[250px]">{file.name}</p>
                      <p className="text-xs text-slate-500">{(file.size / 1024).toFixed(2)} KB</p>
                    </div>
                    {status !== 'processing' && status !== 'success' && (
                      <span className="text-xs font-bold text-green-600 bg-green-100 px-2 py-1 rounded">File Selected</span>
                    )}
                  </>
                ) : (
                  <>
                    <div className="w-12 h-12 bg-slate-100 rounded-full flex items-center justify-center mb-1">
                      <UploadCloud className="w-6 h-6 text-slate-400" />
                    </div>
                    <p className="text-sm font-medium text-slate-700">Click to upload or drag & drop</p>
                    <p className="text-xs text-slate-400">Any file type up to 500MB recommended</p>
                  </>
                )}
              </div>
            </div>

            <div className={`transition-opacity duration-300 ${!file ? 'opacity-50 pointer-events-none' : 'opacity-100'}`}>
              <label className="block text-sm font-semibold text-slate-700 mb-2">
                {activeTab === 'encrypt' ? 'Set Encryption Password' : 'Enter Decryption Password'}
              </label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={activeTab === 'encrypt' ? 'Create a strong password...' : 'Enter the password...'}
                  className="w-full pl-4 pr-12 py-3 bg-slate-50 border border-slate-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500 outline-none transition-all font-mono text-sm"
                  disabled={status === 'processing' || status === 'success'}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 p-1"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {activeTab === 'encrypt' && (
                <p className="text-[10px] text-slate-400 mt-2 flex items-center gap-1">
                  <AlertCircle className="w-3 h-3" />
                  We do not store this password. If you lose it, the file cannot be recovered.
                </p>
              )}
            </div>

            {status === 'success' ? (
              <div className="animate-fade-in space-y-4 pt-2">
                <div className="p-4 bg-green-50 border border-green-200 rounded-lg flex flex-col items-center text-center gap-2">
                  <div className="w-10 h-10 bg-green-100 rounded-full flex items-center justify-center">
                    <ShieldCheck className="w-6 h-6 text-green-600" />
                  </div>
                  <h3 className="font-bold text-green-800">Operation Successful!</h3>
                  <p className="text-sm text-green-700">{statusMessage}</p>
                </div>
                
                <a
                  href={processedFile?.url}
                  download={processedFile?.name}
                  className="flex items-center justify-center gap-2 w-full bg-blue-600 hover:bg-blue-700 text-white font-bold py-3.5 rounded-lg shadow-lg hover:shadow-xl transition-all transform hover:-translate-y-0.5"
                >
                  <Download className="w-5 h-5" />
                  Download {processedFile?.name}
                </a>
                
                <button
                  onClick={resetAll}
                  className="w-full py-3 text-slate-500 font-semibold text-sm hover:text-slate-800 transition-colors flex items-center justify-center gap-2"
                >
                  <RefreshCw className="w-4 h-4" />
                  Process Another File
                </button>
              </div>
            ) : (
              <div className="pt-2">
                {status === 'processing' ? (
                  <div className="space-y-3">
                    <div className="flex justify-between text-xs font-semibold text-slate-500 mb-1">
                      <span>{statusMessage}</span>
                      <span>{progress}%</span>
                    </div>
                    <div className="h-2 w-full bg-slate-100 rounded-full overflow-hidden">
                      <div 
                        className={`h-full transition-all duration-300 ${activeTab === 'encrypt' ? 'bg-blue-600' : 'bg-indigo-600'}`} 
                        style={{ width: `${progress}%` }}
                      ></div>
                    </div>
                  </div>
                ) : (
                  <button
                    onClick={activeTab === 'encrypt' ? handleEncrypt : handleDecrypt}
                    disabled={!file || !password || status === 'processing'}
                    className={`w-full flex items-center justify-center gap-2 py-3.5 rounded-lg font-bold text-white shadow-md transition-all ${
                      !file || !password 
                        ? 'bg-slate-300 cursor-not-allowed' 
                        : activeTab === 'encrypt' 
                          ? 'bg-blue-600 hover:bg-blue-700 hover:shadow-lg transform active:scale-95' 
                          : 'bg-indigo-600 hover:bg-indigo-700 hover:shadow-lg transform active:scale-95'
                    }`}
                  >
                    {activeTab === 'encrypt' ? <Lock className="w-4 h-4" /> : <Unlock className="w-4 h-4" />}
                    {activeTab === 'encrypt' ? 'Encrypt File Now' : 'Unlock & Restore'}
                  </button>
                )}
                
                {status === 'error' && (
                  <div className="mt-4 p-3 bg-red-50 text-red-700 text-sm rounded-lg border border-red-200 flex items-start gap-2">
                    <AlertCircle className="w-5 h-5 shrink-0" />
                    <p>{statusMessage}</p>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        

      </main>
    </div>
  );
}