using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace HomeVault {
    public class FolderPicker {
        [ComImport]
        [Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")]
        [ClassInterface(ClassInterfaceType.None)]
        private class FileOpenDialogRCW {}

        [ComImport]
        [Guid("42f85136-db7e-439c-85f1-e4075d135fc8")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IFileOpenDialog {
            [PreserveSig] int Show(IntPtr parent);
            void SetFileTypes();
            void SetFileTypeIndex();
            void GetFileTypeIndex();
            void Advise();
            void Unadvise();
            void SetOptions(uint fos);
            void GetOptions(out uint fos);
            void SetDefaultFolder(IShellItem psi);
            void SetFolder(IShellItem psi);
            void GetFolder(out IShellItem ppsi);
            void GetCurrentSelection(out IShellItem ppsi);
            void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string pszName);
            void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string pszName);
            void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
            void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string pszText);
            void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string pszLabel);
            void GetResult(out IShellItem ppsi);
            void AddPlace();
            void SetDefaultExtension();
            void Close();
            void SetClientGuid();
            void ClearClientData();
            void SetFilter();
        }

        [ComImport]
        [Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IShellItem {
            void BindToHandler();
            void GetParent();
            void GetDisplayName(uint sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);
            void GetAttributes();
            void Compare();
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int SHCreateItemFromParsingName(
            [MarshalAs(UnmanagedType.LPWStr)] string pszPath,
            IntPtr pbc,
            [MarshalAs(UnmanagedType.LPStruct)] Guid riid,
            out IShellItem ppv);

        private const uint FOS_PICKFOLDERS = 0x00000020;
        private const uint FOS_FORCEFILESYSTEM = 0x00000040;
        private const uint FOS_ALLNONSTORAGEITEMS = 0x00000080;
        private const uint FOS_NOVALIDATE = 0x00000100;
        private const uint SIGDN_FILESYSPATH = 0x80058000;

        public static string ShowDialog(string initialPath = null) {
            IFileOpenDialog dialog = (IFileOpenDialog)new FileOpenDialogRCW();
            try {
                uint options;
                dialog.GetOptions(out options);
                dialog.SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_NOVALIDATE);
                dialog.SetTitle("Open");
                dialog.SetOkButtonLabel("Open");

                // Set initial folder if given, otherwise try D:\ then C:\
                string startDir = initialPath;
                if (string.IsNullOrEmpty(startDir) || !Directory.Exists(startDir)) {
                    if (Directory.Exists(@"D:\")) {
                        startDir = @"D:\";
                    } else if (Directory.Exists(@"C:\")) {
                        startDir = @"C:\";
                    }
                }

                if (!string.IsNullOrEmpty(startDir) && Directory.Exists(startDir)) {
                    try {
                        IShellItem initialFolderItem;
                        Guid iid = new Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE");
                        int hr = SHCreateItemFromParsingName(startDir, IntPtr.Zero, iid, out initialFolderItem);
                        if (hr == 0 && initialFolderItem != null) {
                            dialog.SetFolder(initialFolderItem);
                        }
                    } catch {
                        // ignore and continue
                    }
                }

                // Pass IntPtr.Zero so the dialog attaches to the desktop without an invisible owner
                int showResult = dialog.Show(IntPtr.Zero);
                if (showResult == 0) { // S_OK
                    IShellItem resultItem;
                    dialog.GetResult(out resultItem);
                    if (resultItem != null) {
                        string selectedPath;
                        resultItem.GetDisplayName(SIGDN_FILESYSPATH, out selectedPath);
                        return selectedPath;
                    }
                }
                return null;
            } catch {
                return null;
            }
        }
    }
}
