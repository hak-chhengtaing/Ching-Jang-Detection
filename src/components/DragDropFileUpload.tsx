import React, { useEffect, useRef, useState } from 'react';
import { FileText, Image as ImageIcon, UploadCloud, X } from 'lucide-react';
import type { Language } from '../shared/types';
import { TRANSLATIONS } from '../shared/i18n';
import {
  formatFileSize,
  getAllowedExtensionsForMode,
  getReadableFileType,
  validateSelectedFile,
  type FileScanMode,
} from '../shared/fileValidation';

interface DragDropFileUploadProps {
  mode: FileScanMode;
  language: Language;
  selectedFile: File | null;
  disabled?: boolean;
  onFileChange: (file: File | null) => void;
  onValidationError: (message: string | null) => void;
}

export const DragDropFileUpload: React.FC<DragDropFileUploadProps> = ({
  mode,
  language,
  selectedFile,
  disabled = false,
  onFileChange,
  onValidationError,
}) => {
  const t = TRANSLATIONS[language];
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const dragDepthRef = useRef(0);
  const [isDragging, setIsDragging] = useState(false);

  const acceptAttr = getAllowedExtensionsForMode(mode).join(',');

  // Reset native file input value whenever external selectedFile becomes null (e.g., tab switch)
  useEffect(() => {
    if (!selectedFile && fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }, [selectedFile]);

  const handleCandidateFile = (file: File | null | undefined) => {
    if (!file) return;
    const validation = validateSelectedFile(file, mode, language);
    if (!validation.valid) {
      onFileChange(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
      onValidationError(
        validation.errorMessage ||
          'ប្រភេទឯកសារ ឬទំហំឯកសារមិនត្រឹមត្រូវទេ។'
      );
      return;
    }

    onValidationError(null);
    onFileChange(file);
  };

  const handleOpenPicker = () => {
    if (disabled) return;
    fileInputRef.current?.click();
  };

  const handleClearFile = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (disabled) return;
    onFileChange(null);
    onValidationError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleDragEnter = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (disabled) return;
    dragDepthRef.current += 1;
    setIsDragging(true);
  };

  const handleDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (disabled) return;
    if (e.dataTransfer) {
      e.dataTransfer.dropEffect = 'copy';
    }
    if (!isDragging) {
      setIsDragging(true);
    }
  };

  const handleDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) {
      setIsDragging(false);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = 0;
    setIsDragging(false);
    if (disabled) return;

    const droppedFile = e.dataTransfer?.files?.[0];
    handleCandidateFile(droppedFile);
  };

  const FileIcon = mode === 'document' ? FileText : ImageIcon;

  return (
    <div className="space-y-2.5">
      <div
        data-testid="file-dropzone"
        data-drag-active={isDragging ? 'true' : 'false'}
        onClick={handleOpenPicker}
        onDragEnter={handleDragEnter}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={`rounded-xl border-2 border-dashed p-5 text-center transition-colors cursor-pointer ${
          disabled ? 'opacity-60 cursor-not-allowed' : ''
        } ${
          isDragging
            ? 'border-sky-600 bg-sky-50 ring-2 ring-sky-200'
            : 'border-slate-300 bg-slate-50 hover:border-sky-400 hover:bg-sky-50/40'
        }`}
      >
        <input
          ref={fileInputRef}
          id="file-upload-input"
          data-testid="file-upload-input"
          type="file"
          accept={acceptAttr}
          disabled={disabled}
          onChange={(e) => {
            const picked = e.target.files?.[0];
            handleCandidateFile(picked);
          }}
          className="sr-only"
        />

        <div className="flex flex-col items-center gap-2.5">
          <div
            className={`w-11 h-11 rounded-full flex items-center justify-center transition-colors ${
              isDragging
                ? 'bg-sky-100 text-sky-700'
                : 'bg-white border border-slate-200 text-slate-500'
            }`}
          >
            <UploadCloud className="w-5 h-5" aria-hidden="true" />
          </div>

          <div className="space-y-1 max-w-sm">
            {isDragging ? (
              <p className="text-sm font-semibold text-sky-800">
                {t.dropHereActive}
              </p>
            ) : (
              <>
                <p className="text-xs sm:text-sm font-medium text-slate-800 leading-relaxed">
                  {t.dragDropInstructionKm}
                </p>
                {language === 'en' && (
                  <p className="text-xs text-slate-600">{t.dragDropInstructionEn}</p>
                )}
              </>
            )}
            <p className="text-xs text-slate-500">
              {mode === 'document' ? t.supportedDocTypes : t.supportedImgTypes}
            </p>
          </div>

          <button
            type="button"
            data-testid="choose-file-button"
            disabled={disabled}
            onClick={(e) => {
              e.stopPropagation();
              handleOpenPicker();
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-50 transition-colors"
          >
            {t.chooseFileButton}
          </button>
        </div>
      </div>

      {selectedFile && (
        <div
          data-testid="selected-file-preview"
          onClick={(e) => e.stopPropagation()}
          className="flex items-start justify-between gap-3 px-3.5 py-2.5 bg-white border border-slate-200 rounded-lg text-xs text-slate-800"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-md bg-sky-50 border border-sky-200 text-sky-700 flex items-center justify-center shrink-0 mt-0.5">
              <FileIcon className="w-4 h-4" aria-hidden="true" />
            </div>
            <div className="min-w-0 space-y-0.5">
              <p className="text-xs font-semibold text-slate-900 break-words">
                {selectedFile.name}
              </p>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-500">
                <span data-testid="selected-file-type">
                  {t.fileTypeLabel}: {getReadableFileType(selectedFile)}
                </span>
                <span aria-hidden="true">·</span>
                <span data-testid="selected-file-size" className="tabular-nums">
                  {formatFileSize(selectedFile.size)}
                </span>
              </div>
            </div>
          </div>

          <button
            type="button"
            data-testid="remove-selected-file"
            aria-label={t.removeFileLabel}
            title={t.removeFileLabel}
            disabled={disabled}
            onClick={handleClearFile}
            className="p-1.5 rounded-md text-slate-400 hover:text-red-600 hover:bg-red-50 transition-colors shrink-0 disabled:opacity-50"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
};
